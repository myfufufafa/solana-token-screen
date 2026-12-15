"""Risk scoring — pure functions, no network.

Implements the screening spec (contract, rug, honeypot, liquidity, dev /
holder intelligence) as one ``analyze()`` call over already-fetched data,
so every rule is unit-testable with fixtures.

Scoring bands: 0-40 GREEN, 41-60 YELLOW, >=61 RED. Any auto-reject flag
or missing core data forces RED. Missing secondary data caps the verdict
at YELLOW and is listed as UNKNOWN — never silently treated as clean.

Since 0.3.0 every rule also emits a structured finding (see
``findings.py``): severity, category, evidence (source + observed
value) and a two-stage verification status — detection on one source,
then corroboration against an independent source where one exists
(``confirmed`` / ``contradicted``), else ``single-source``, and
``unknown`` when the data could not be read. ``auto_reject``, ``flags``
and the UNKNOWN lists are derived from the findings, so the human
report and the machine record cannot drift apart. Scores and verdicts
are unchanged from 0.2.0; points that used to be added silently
(moderate concentration, thin liquidity, few holders) are now visible
findings instead.
"""

from __future__ import annotations

from .constants import (
    BAND_GREEN_MAX,
    BAND_YELLOW_MAX,
    DANGEROUS_EXTENSIONS,
    GRAD_MCAP_USD,
    NULL_ADDRESS,
    TOKEN_2022_PROGRAM,
    TOP10_HIGH_PCT,
    TOP10_MED_PCT,
    TOP10_REJECT_PCT,
)
from .findings import make_finding, summarize, validate_findings

# Holder concentration from RPC vs RugCheck: agreement within this many
# percentage points corroborates; beyond the wider bound the sources
# contradict each other (timing alone should not explain that much).
_CONC_AGREE_PP = 2.0
_CONC_CONTRADICT_PP = 5.0


def _short(addr):
    return f"{str(addr)[:10]}..." if addr else None


def analyze(mint: str, mint_info: dict | None,
            rugcheck: dict | None, rugcheck_raw: dict | None,
            pair_stats: dict | None,
            holders_pct: float | None) -> dict:
    """Score one token. Inputs are the raw outputs of ``sources``.

    ``pair_stats`` may be None (token never traded on a DEX); ``mint_info``
    None means the mint account could not be read — that is missing CORE
    data and forces RED.
    """
    stats = pair_stats or {}
    rep: dict = {
        "mint": mint,
        "symbol": stats.get("symbol"),
        "dex": stats.get("dex"),
        "mcap": stats.get("mcap"),
        "vol24": stats.get("vol24"),
    }
    findings: list[dict] = []

    def add(finding_id, category, title, *, points=0, auto_reject=False,
            source, observed, status="single-source", detail="",
            severity=None):
        findings.append(make_finding(
            finding_id, category, title, points=points,
            auto_reject=auto_reject, source=source, observed=observed,
            verification_status=status, verification_detail=detail,
            severity=severity))
        return points

    def unknown(finding_id, title, *, core):
        # Core unknowns force RED, so they carry critical severity even
        # though they add no points; secondary unknowns cap at YELLOW.
        add(finding_id, "data", title, source="none (unreadable)",
            observed=None, status="unknown",
            detail="core data" if core else "secondary data",
            severity="critical" if core else "medium")

    # Transfer fee first: it corroborates (or not) the on-chain
    # transferFeeConfig extension below.
    meta = (rugcheck_raw or {}).get("tokenMeta") or {}
    transfer_fee = (rugcheck_raw or {}).get("transferFee") or {}
    tf_pct = transfer_fee.get("pct") if isinstance(transfer_fee, dict) \
        else transfer_fee
    exts = set((mint_info or {}).get("extensions") or [])

    # ---- §1 contract ----
    if mint_info is None:
        unknown("mint-info-unreadable",
                "mint info unreadable (RPC failed / account missing)",
                core=True)
        rep["mint_authority"] = "UNKNOWN"
        rep["freeze_authority"] = "UNKNOWN"
        rep["program"] = "UNKNOWN"
        rep["extensions"] = "UNKNOWN"
    else:
        rep["program"] = ("Token-2022" if mint_info.get("owner")
                          == TOKEN_2022_PROGRAM else "SPL Token")
        ma = mint_info.get("mint_authority")
        fa = mint_info.get("freeze_authority")
        rep["mint_authority"] = ("REVOKED" if not ma
                                 else f"ACTIVE ({_short(ma)})")
        rep["freeze_authority"] = ("REVOKED" if not fa
                                   else f"ACTIVE ({_short(fa)})")
        if ma:
            add("mint-authority-active", "contract",
                "mint authority still active", auto_reject=True,
                source="solana-rpc", observed=_short(ma),
                detail="on-chain account state; no second source")
        if fa:
            add("freeze-authority-active", "contract",
                "freeze authority still active (honeypot?)",
                auto_reject=True, source="solana-rpc",
                observed=_short(fa),
                detail="on-chain account state; no second source")
        rep["extensions"] = ",".join(sorted(exts)) if exts else "none"
        bad = DANGEROUS_EXTENSIONS & exts
        if bad:
            corroborated = "transferFeeConfig" in bad and bool(tf_pct)
            add("dangerous-extension", "contract",
                f"dangerous extension(s): {','.join(sorted(bad))}",
                auto_reject=True, source="solana-rpc",
                observed=sorted(bad),
                status="confirmed" if corroborated else "single-source",
                detail=(f"RugCheck reports a {tf_pct}% transfer fee, "
                        "matching the on-chain transferFeeConfig"
                        if corroborated else
                        "on-chain extension list; no second source"))

    # Update authority + transfer fee (RugCheck raw report).
    upd = meta.get("updateAuthority")
    rep["update_authority"] = ("REVOKED/null" if not upd or upd == NULL_ADDRESS
                               else f"ACTIVE ({_short(upd)})")
    rep["metadata_mutable"] = meta.get("mutable")
    if upd and upd != NULL_ADDRESS:
        add("update-authority-active", "contract",
            "update authority still active (metadata can change)",
            points=15, source="rugcheck", observed=_short(upd))
    rep["transfer_fee"] = f"{tf_pct}%" if tf_pct is not None else "UNKNOWN"
    if tf_pct:
        on_chain = "transferFeeConfig" in exts
        add("transfer-fee", "contract",
            f"transfer fee {tf_pct}% (hidden tax)", auto_reject=True,
            source="rugcheck", observed=tf_pct,
            status="confirmed" if on_chain else "single-source",
            detail=("on-chain transferFeeConfig extension present"
                    if on_chain else
                    "RugCheck only; no transferFeeConfig extension seen "
                    "on-chain" if mint_info is not None else
                    "RugCheck only; mint account unreadable"))
    rep["token_name"] = meta.get("name") or rep["symbol"]

    # ---- §2/§5 holders + dev + insiders ----
    rc = rugcheck or {}
    top10 = rc.get("top10_pct")
    largest = rc.get("largest_pct")
    rc_conc = (top10 - largest) if (top10 is not None
                                    and largest is not None) else None
    conc = holders_pct if holders_pct is not None else rc_conc
    rep["top10_total_pct"] = top10
    rep["top10_largest_pct"] = largest
    rep["top10_ex_largest_pct"] = conc
    # RugCheck reports totalHolders 0 when it has no holder data — treat
    # 0 as missing, not as "this token has no holders".
    total_holders = (rugcheck_raw or {}).get("totalHolders")
    rep["total_holders"] = total_holders if total_holders else None

    def conc_verification():
        if holders_pct is not None and rc_conc is not None:
            diff = abs(holders_pct - rc_conc)
            if diff <= _CONC_AGREE_PP:
                return ("confirmed",
                        f"RPC {holders_pct:.1f}% vs RugCheck "
                        f"{rc_conc:.1f}% (diff {diff:.1f}pp)")
            if diff > _CONC_CONTRADICT_PP:
                return ("contradicted",
                        f"RPC {holders_pct:.1f}% vs RugCheck "
                        f"{rc_conc:.1f}% (diff {diff:.1f}pp) — scored on "
                        "the RPC figure; disagreement kept, not averaged")
            return ("single-source",
                    f"RPC {holders_pct:.1f}% vs RugCheck {rc_conc:.1f}% "
                    f"(diff {diff:.1f}pp, inconclusive)")
        return ("single-source",
                "RPC only" if holders_pct is not None else "RugCheck only")

    if conc is None:
        unknown("holder-concentration-unknown",
                "holder concentration (RPC 429 / RugCheck failed)",
                core=False)
    elif conc > TOP10_REJECT_PCT:
        status, detail = conc_verification()
        add("holder-concentration-reject", "holders",
            f"top-10 ex-largest {conc:.0f}% (distribution manipulation?)",
            auto_reject=True, source="solana-rpc+rugcheck",
            observed=round(conc, 2), status=status, detail=detail)
    elif conc > TOP10_HIGH_PCT:
        status, detail = conc_verification()
        add("holder-concentration-high", "holders",
            f"concentrated holders {conc:.0f}%", points=15,
            source="solana-rpc+rugcheck", observed=round(conc, 2),
            status=status, detail=detail)
    elif conc > TOP10_MED_PCT:
        status, detail = conc_verification()
        add("holder-concentration-medium", "holders",
            f"moderately concentrated holders {conc:.0f}%", points=8,
            source="solana-rpc+rugcheck", observed=round(conc, 2),
            status=status, detail=detail)

    rep["dev_wallet"] = (rugcheck_raw or {}).get("creator") or "UNKNOWN"
    rep["dev_balance"] = (rugcheck_raw or {}).get("creatorBalance")
    rep["dev_tokens_created"] = (rugcheck_raw or {}).get("creatorTokens")
    if rugcheck_raw is None:
        unknown("rugcheck-unreadable", "RugCheck report unreadable",
                core=False)
    else:
        if rc.get("creator_rugged"):
            add("creator-rugged-history", "creator",
                "creator has rugged tokens before", auto_reject=True,
                source="rugcheck", observed=True)
        if rugcheck_raw.get("rugged"):
            add("token-flagged-rugged", "creator",
                "this token was flagged rugged", auto_reject=True,
                source="rugcheck", observed=True)
        if rep["dev_balance"]:
            add("creator-still-holds", "creator",
                f"creator still holds {rep['dev_balance']}", points=8,
                source="rugcheck", observed=rep["dev_balance"])
        nets = rugcheck_raw.get("insiderNetworks") or []
        insiders = rugcheck_raw.get("graphInsidersDetected") or 0
        rep["insider_networks"] = len(nets)
        rep["insiders_detected"] = insiders
        if nets:
            add("insider-network", "insiders",
                f"insider network: {len(nets)} networks, "
                f"{insiders} accounts", points=20, source="rugcheck",
                observed={"networks": len(nets), "accounts": insiders})
        elif insiders:
            add("insider-accounts", "insiders",
                f"insider accounts detected: {insiders}", points=10,
                source="rugcheck", observed=insiders)
        # RugCheck's own risks: points are capped in aggregate
        # (danger <= 20, warn <= 9); allocate the cap across findings
        # so finding points always sum to the scored contribution.
        dangers = [r for r in (rugcheck_raw.get("risks") or [])
                   if isinstance(r, dict) and r.get("level") == "danger"]
        warns = [r for r in (rugcheck_raw.get("risks") or [])
                 if isinstance(r, dict) and r.get("level") == "warn"]
        for i, r in enumerate(dangers):
            add(f"rugcheck-danger-{i + 1}", "market",
                f"RugCheck danger: {r.get('name')}",
                points=min(10, max(0, 20 - 10 * i)), source="rugcheck",
                observed=r.get("name"), severity="medium")
        for i, r in enumerate(warns):
            add(f"rugcheck-warn-{i + 1}", "market",
                f"RugCheck warn: {r.get('name')}",
                points=min(3, max(0, 9 - 3 * i)), source="rugcheck",
                observed=r.get("name"), severity="low")
        rep["rugcheck_score"] = rugcheck_raw.get("score_normalised")

    # ---- §3 honeypot / sellability (observed sells only, no test tx) ----
    tx_h1 = stats.get("txns_h1") or {}
    tx_h24 = stats.get("txns_h24") or {}
    buys_h1, sells_h1 = tx_h1.get("buys") or 0, tx_h1.get("sells") or 0
    rep["buys_h1"], rep["sells_h1"] = buys_h1, sells_h1
    rep["buys_h24"], rep["sells_h24"] = (tx_h24.get("buys") or 0,
                                         tx_h24.get("sells") or 0)
    if buys_h1 >= 10 and sells_h1 == 0:
        add("no-sells-last-hour", "sellability",
            "buys in last hour but 0 sells (sellability suspect)",
            points=20, source="dexscreener",
            observed={"buys_h1": buys_h1, "sells_h1": sells_h1})
    elif buys_h1 < 10:
        add("quiet-last-hour", "sellability",
            "last hour quiet (sellability hard to judge)", points=10,
            source="dexscreener",
            observed={"buys_h1": buys_h1, "sells_h1": sells_h1})
    rep["sell_test"] = ("NOT tested via transaction (no position, no test "
                        "buy). Proxy: "
                        f"{sells_h1} sells observed 1h / "
                        f"{rep['sells_h24']} sells 24h.")
    honey = []
    if mint_info and (DANGEROUS_EXTENSIONS & exts):
        honey.append("dangerous extension")
    if mint_info and mint_info.get("freeze_authority"):
        honey.append("freeze authority active")
    if buys_h1 >= 10 and sells_h1 == 0:
        honey.append("no sells in last hour")
    rep["honeypot"] = "; ".join(honey) if honey else "no indicator"

    # ---- §4 liquidity ----
    if stats.get("dex") == "pumpfun":
        prog = min(100, (stats.get("mcap") or 0) / GRAD_MCAP_USD * 100)
        rep["liquidity"] = f"bonding curve (no LP), progress ~{prog:.0f}%"
        rep["liquidity_status"] = ("curve is program-controlled "
                                   "(dev cannot pull); migrates on graduation")
        if prog >= 85:
            add("near-graduation", "liquidity",
                f"curve ~{prog:.0f}% (near graduation, migration risk)",
                points=8, source="dexscreener",
                observed=round(prog, 1))
        rep["lp_locked"] = "N/A (bonding curve)"
    else:
        liq = stats.get("liq") or 0
        rep["liquidity"] = f"${liq:,.0f} (AMM {stats.get('dex')})"
        # Verified 24 Nov 2026: RugCheck returns NO locker data for
        # PumpSwap pairs (empty lockers, 0 providers even for healthy
        # graduated tokens), so LP-lock status for AMM tokens is UNKNOWN
        # and the verdict is capped at YELLOW — absence of data is not
        # evidence the LP is unlocked.
        lockers = (rugcheck_raw or {}).get("lockers") if rugcheck_raw else None
        if lockers:
            rep["lp_locked"] = f"LOCKED ({len(lockers)} locker(s))"
            rep["liquidity_status"] = "LP locked"
        else:
            rep["lp_locked"] = "UNKNOWN (RugCheck gives no locker data)"
            rep["liquidity_status"] = "UNKNOWN — cannot verify"
            unknown("lp-lock-unverifiable",
                    "LP-lock status unverifiable (RugCheck empty)",
                    core=False)
        if liq < 10_000:
            add("low-liquidity", "liquidity",
                f"low liquidity ${liq:,.0f}", points=15,
                source="dexscreener", observed=liq)
        elif liq < 20_000:
            add("thin-liquidity", "liquidity",
                f"thin liquidity ${liq:,.0f}", points=10,
                source="dexscreener", observed=liq)
    holders = rep["total_holders"]
    if holders is not None:
        if holders < 50:
            add("few-holders", "holders", f"only {holders} holders",
                points=10, source="rugcheck", observed=holders)
        elif holders < 100:
            add("few-holders", "holders", f"only {holders} holders",
                points=5, source="rugcheck", observed=holders)

    # ---- momentum ----
    chg_h1 = stats.get("chg_h1")
    rep["chg_h1"] = chg_h1
    if chg_h1 is not None:
        if chg_h1 > 150 or chg_h1 < -50:
            add("momentum-extreme", "market",
                f"h1 {chg_h1:+.0f}% extreme", points=15,
                source="dexscreener", observed=chg_h1)
        elif chg_h1 > 60:
            add("momentum-hot", "market",
                f"h1 already +{chg_h1:.0f}% (buying the top?)",
                points=8, source="dexscreener", observed=chg_h1)
    rep["chg_m5"] = stats.get("chg_m5")
    rep["wash_trading"] = "UNKNOWN (cannot judge from free APIs)"
    rep["liq_change"] = "UNKNOWN (no historical liquidity data)"
    rep["prelaunch_dist"] = "UNKNOWN (no pre-launch distribution data)"
    rep["dev_sell_pattern"] = "UNKNOWN (no dev sell history)"

    # ---- derive the legacy lists + verdict from the findings ----
    validate_findings(findings)
    risk = sum(f["points"] for f in findings)
    auto_red = [f["title"] for f in findings if f["auto_reject"]]
    flags = [f["title"] for f in findings
             if not f["auto_reject"] and f["category"] != "data"]
    unk_core = [f["title"] for f in findings
                if f["category"] == "data"
                and f["verification"]["detail"] == "core data"]
    unk_sec = [f["title"] for f in findings
               if f["category"] == "data"
               and f["verification"]["detail"] == "secondary data"]
    rep["findings"] = findings
    rep["findings_summary"] = summarize(findings)
    rep["risk_score"] = min(100, risk)
    rep["auto_reject"] = auto_red
    rep["flags"] = flags
    rep["unknown_core"] = unk_core
    rep["unknown_secondary"] = unk_sec
    if auto_red or unk_core or risk >= BAND_YELLOW_MAX + 1:
        rep["verdict"] = "RED"
    elif risk >= BAND_GREEN_MAX + 1 or unk_sec:
        rep["verdict"] = "YELLOW"
    else:
        rep["verdict"] = "GREEN"
    return rep
