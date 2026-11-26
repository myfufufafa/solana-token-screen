"""Risk scoring — pure functions, no network.

Implements the screening spec (contract, rug, honeypot, liquidity, dev /
holder intelligence) as one ``analyze()`` call over already-fetched data,
so every rule is unit-testable with fixtures.

Scoring bands: 0-40 GREEN, 41-60 YELLOW, >=61 RED. Any auto-reject flag
or missing core data forces RED. Missing secondary data caps the verdict
at YELLOW and is listed as UNKNOWN — never silently treated as clean.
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
    pair = stats.get("pair") or {}
    rep: dict = {
        "mint": mint,
        "symbol": stats.get("symbol"),
        "dex": stats.get("dex"),
        "mcap": stats.get("mcap"),
        "vol24": stats.get("vol24"),
    }
    risk = 0
    auto_red: list[str] = []
    flags: list[str] = []
    unk_core: list[str] = []
    unk_sec: list[str] = []

    # ---- §1 contract ----
    if mint_info is None:
        unk_core.append("mint info unreadable (RPC failed / account missing)")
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
            auto_red.append("mint authority still active")
        if fa:
            auto_red.append("freeze authority still active (honeypot?)")
        exts = set(mint_info.get("extensions") or [])
        rep["extensions"] = ",".join(sorted(exts)) if exts else "none"
        bad = DANGEROUS_EXTENSIONS & exts
        if bad:
            auto_red.append(
                f"dangerous extension(s): {','.join(sorted(bad))}")

    # Update authority + transfer fee (RugCheck raw report).
    meta = (rugcheck_raw or {}).get("tokenMeta") or {}
    upd = meta.get("updateAuthority")
    rep["update_authority"] = ("REVOKED/null" if not upd or upd == NULL_ADDRESS
                               else f"ACTIVE ({_short(upd)})")
    rep["metadata_mutable"] = meta.get("mutable")
    if upd and upd != NULL_ADDRESS:
        risk += 15
        flags.append("update authority still active (metadata can change)")
    transfer_fee = (rugcheck_raw or {}).get("transferFee") or {}
    tf_pct = transfer_fee.get("pct") if isinstance(transfer_fee, dict) \
        else transfer_fee
    rep["transfer_fee"] = f"{tf_pct}%" if tf_pct is not None else "UNKNOWN"
    if tf_pct:
        auto_red.append(f"transfer fee {tf_pct}% (hidden tax)")
    rep["token_name"] = meta.get("name") or rep["symbol"]

    # ---- §2/§5 holders + dev + insiders ----
    rc = rugcheck or {}
    top10 = rc.get("top10_pct")
    largest = rc.get("largest_pct")
    conc = holders_pct
    if conc is None and top10 is not None and largest is not None:
        conc = top10 - largest
    rep["top10_total_pct"] = top10
    rep["top10_largest_pct"] = largest
    rep["top10_ex_largest_pct"] = conc
    # RugCheck reports totalHolders 0 when it has no holder data — treat
    # 0 as missing, not as "this token has no holders".
    total_holders = (rugcheck_raw or {}).get("totalHolders")
    rep["total_holders"] = total_holders if total_holders else None
    if conc is None:
        unk_sec.append("holder concentration (RPC 429 / RugCheck failed)")
    elif conc > TOP10_REJECT_PCT:
        auto_red.append(
            f"top-10 ex-largest {conc:.0f}% (distribution manipulation?)")
    elif conc > TOP10_HIGH_PCT:
        risk += 15
        flags.append(f"concentrated holders {conc:.0f}%")
    elif conc > TOP10_MED_PCT:
        risk += 8

    rep["dev_wallet"] = (rugcheck_raw or {}).get("creator") or "UNKNOWN"
    rep["dev_balance"] = (rugcheck_raw or {}).get("creatorBalance")
    rep["dev_tokens_created"] = (rugcheck_raw or {}).get("creatorTokens")
    if rugcheck_raw is None:
        unk_sec.append("RugCheck report unreadable")
    else:
        if rc.get("creator_rugged"):
            auto_red.append("creator has rugged tokens before")
        if rugcheck_raw.get("rugged"):
            auto_red.append("this token was flagged rugged")
        if rep["dev_balance"]:
            risk += 8
            flags.append(f"creator still holds {rep['dev_balance']}")
        nets = rugcheck_raw.get("insiderNetworks") or []
        insiders = rugcheck_raw.get("graphInsidersDetected") or 0
        rep["insider_networks"] = len(nets)
        rep["insiders_detected"] = insiders
        if nets:
            risk += 20
            flags.append(f"insider network: {len(nets)} networks, "
                         f"{insiders} accounts")
        elif insiders:
            risk += 10
            flags.append(f"insider accounts detected: {insiders}")
        dangers = [r for r in (rugcheck_raw.get("risks") or [])
                   if isinstance(r, dict) and r.get("level") == "danger"]
        warns = [r for r in (rugcheck_raw.get("risks") or [])
                 if isinstance(r, dict) and r.get("level") == "warn"]
        risk += min(20, 10 * len(dangers)) + min(9, 3 * len(warns))
        for r in dangers + warns:
            flags.append(f"RugCheck {r.get('level')}: {r.get('name')}")
        rep["rugcheck_score"] = rugcheck_raw.get("score_normalised")

    # ---- §3 honeypot / sellability (observed sells only, no test tx) ----
    tx_h1 = stats.get("txns_h1") or {}
    tx_h24 = stats.get("txns_h24") or {}
    buys_h1, sells_h1 = tx_h1.get("buys") or 0, tx_h1.get("sells") or 0
    rep["buys_h1"], rep["sells_h1"] = buys_h1, sells_h1
    rep["buys_h24"], rep["sells_h24"] = (tx_h24.get("buys") or 0,
                                         tx_h24.get("sells") or 0)
    if buys_h1 >= 10 and sells_h1 == 0:
        risk += 20
        flags.append("buys in last hour but 0 sells (sellability suspect)")
    elif buys_h1 < 10:
        risk += 10
        flags.append("last hour quiet (sellability hard to judge)")
    rep["sell_test"] = ("NOT tested via transaction (no position, no test "
                        "buy). Proxy: "
                        f"{sells_h1} sells observed 1h / "
                        f"{rep['sells_h24']} sells 24h.")
    honey = []
    if mint_info and (DANGEROUS_EXTENSIONS
                      & set(mint_info.get("extensions") or [])):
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
            risk += 8
            flags.append(f"curve ~{prog:.0f}% (near graduation, migration risk)")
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
            unk_sec.append("LP-lock status unverifiable (RugCheck empty)")
        if liq < 10_000:
            risk += 15
            flags.append(f"low liquidity ${liq:,.0f}")
        elif liq < 20_000:
            risk += 10
    holders = rep["total_holders"]
    if holders is not None:
        if holders < 50:
            risk += 10
            flags.append(f"only {holders} holders")
        elif holders < 100:
            risk += 5

    # ---- momentum ----
    chg_h1 = stats.get("chg_h1")
    rep["chg_h1"] = chg_h1
    if chg_h1 is not None:
        if chg_h1 > 150 or chg_h1 < -50:
            risk += 15
            flags.append(f"h1 {chg_h1:+.0f}% extreme")
        elif chg_h1 > 60:
            risk += 8
            flags.append(f"h1 already +{chg_h1:.0f}% (buying the top?)")
    rep["chg_m5"] = stats.get("chg_m5")
    rep["wash_trading"] = "UNKNOWN (cannot judge from free APIs)"
    rep["liq_change"] = "UNKNOWN (no historical liquidity data)"
    rep["prelaunch_dist"] = "UNKNOWN (no pre-launch distribution data)"
    rep["dev_sell_pattern"] = "UNKNOWN (no dev sell history)"

    rep["risk_score"] = min(100, risk)
    rep["auto_reject"] = auto_red
    rep["flags"] = flags
    rep["unknown_core"] = unk_core
    rep["unknown_secondary"] = unk_sec
    if auto_red or unk_core or risk >= 61:
        rep["verdict"] = "RED"
    elif risk >= BAND_GREEN_MAX + 1 or unk_sec:
        rep["verdict"] = "YELLOW"
    else:
        rep["verdict"] = "GREEN"
    return rep
