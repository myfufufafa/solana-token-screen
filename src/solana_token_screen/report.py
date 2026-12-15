"""Report formatting: human-readable text (spec §8) and machine JSON."""

from __future__ import annotations

import json


def _fmt(value) -> str:
    if value is None:
        return "UNKNOWN"
    if isinstance(value, float):
        return f"{value:.1f}"
    return str(value)


def format_text(r: dict) -> str:
    """The §8 report layout: one labelled line per check."""
    lines = [
        f"\n[{r['verdict']}] TOKEN: {r.get('symbol')} ({r.get('token_name')}) "
        f"| RISK SCORE: {r['risk_score']}/100",
        f"CONTRACT ADDRESS: {r['mint']}",
        "NETWORK: Solana",
        f"MINT AUTHORITY: {r['mint_authority']} | FREEZE AUTHORITY: "
        f"{r['freeze_authority']} | UPDATE AUTHORITY: "
        f"{r['update_authority']} (mutable: {_fmt(r.get('metadata_mutable'))})",
        f"TOKEN PROGRAM: {r['program']} | EXTENSIONS: {r['extensions']} | "
        f"TRANSFER FEE: {r['transfer_fee']}",
    ]
    if r["top10_total_pct"] is not None:
        top10 = (f"top-10 total {_fmt(r['top10_total_pct'])}%, largest "
                 f"{_fmt(r['top10_largest_pct'])}%, top-10 ex-largest "
                 f"{_fmt(r['top10_ex_largest_pct'])}%, total holders "
                 f"{_fmt(r['total_holders'])}")
    else:
        top10 = "UNKNOWN"
    lines.append(f"TOP 10 HOLDERS: {top10}")
    lines.append(
        f"DEV WALLET: {_fmt(r['dev_wallet'])} | dev balance: "
        f"{_fmt(r['dev_balance'])} | tokens created by dev: "
        f"{_fmt(r['dev_tokens_created'])} | insiders: "
        f"{_fmt(r.get('insider_networks'))} networks / "
        f"{_fmt(r.get('insiders_detected'))} accounts")
    mcap = r.get("mcap")
    vol24 = r.get("vol24")
    lines.append(
        f"LIQUIDITY: {r['liquidity']} | mcap "
        f"{('$' + format(mcap, ',.0f')) if mcap is not None else 'UNKNOWN'} | "
        f"vol24 "
        f"{('$' + format(vol24, ',.0f')) if vol24 is not None else 'UNKNOWN'}")
    lines.append(f"LIQUIDITY STATUS: {r['liquidity_status']} | "
                 f"LP: {r['lp_locked']}")
    lines.append(f"BUY/SELL TEST: {r['sell_test']}")
    lines.append(f"HONEYPOT INDICATOR: {r['honeypot']}")
    rug = "; ".join(r["auto_reject"] + r["flags"]) \
        if (r["auto_reject"] or r["flags"]) else "no indicator"
    lines.append(f"RUG PULL INDICATOR: {rug}")
    lines.append(f"RISK SCORE: {r['risk_score']}/100 "
                 f"(RugCheck score: {_fmt(r.get('rugcheck_score'))})")
    if r["unknown_core"]:
        lines.append("UNKNOWN (core): " + "; ".join(r["unknown_core"]))
    if r["unknown_secondary"]:
        lines.append("UNKNOWN (secondary): "
                     + "; ".join(r["unknown_secondary"]))
    findings = r.get("findings") or []
    if findings:
        summary = r.get("findings_summary") or {}
        by_sev = summary.get("by_severity") or {}
        counts = ", ".join(f"{k} {by_sev[k]}" for k in
                           ("critical", "high", "medium", "low", "info")
                           if by_sev.get(k))
        lines.append(f"FINDINGS ({len(findings)}: {counts}):")
        for f in findings:
            lines.append(
                f"  [{f['severity'].upper()}] {f['id']} — {f['title']} "
                f"(+{f['points']} pts, {f['evidence']['source']}, "
                f"{f['verification']['status']})")
    lines.append(f"FINAL STATUS: {r['verdict']}")
    return "\n".join(lines)


def format_json(r: dict) -> str:
    """Machine-readable report (same fields, JSON)."""
    return json.dumps(r, indent=2, default=str, sort_keys=True)
