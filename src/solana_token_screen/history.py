"""Screen history: persistent findings across many saved screens.

``--compare`` diffs two screens; a watchlist re-screened weekly produces
a directory of them, and the questions change: which findings never go
away, which flap on and off (a data source intermittently failing looks
exactly like a risk resolving), did an auto-reject ever appear even if
the latest screen is clean, and is the score drifting or stable? This
module answers those from a directory of saved ``--json`` reports,
offline, grouped by mint.

Fail-closed, like compare: every ``*.json`` file in the directory must
be a valid report — one corrupt file aborts the whole history naming
the file, because silently skipping it would fabricate persistence
streaks. Ordering needs ``screened_at`` on every report (reports saved
before 0.4.0 lack it and cannot be ordered — re-screen), and two
screens of the same mint with identical timestamps are rejected as
ambiguous rather than ordered by filename luck.
"""

from __future__ import annotations

import json
import os

from .compare import METRIC_FIELDS, VERDICTS, _parse_screened_at, \
    compare_reports, load_report

_VERDICT_RANK = {name: rank for rank, name in enumerate(VERDICTS)}


def load_history_dir(path: str) -> list:
    """Load every ``*.json`` report in a directory, or raise naming it."""
    if not os.path.isdir(path):
        raise ValueError(f"history: {path} is not a directory")
    names = sorted(name for name in os.listdir(path)
                   if name.endswith(".json"))
    if not names:
        raise ValueError(f"history: no .json reports in {path}")
    return [load_report(os.path.join(path, name), name) for name in names]


def _finding_history(reports: list) -> list:
    """Persistence record per finding id across one mint's screens."""
    total = len(reports)
    ids = sorted({f["id"] for rep in reports for f in rep["findings"]})
    records = []
    for fid in ids:
        present = [any(f["id"] == fid for f in rep["findings"])
                   for rep in reports]
        transitions = sum(1 for a, b in zip(present, present[1:])
                          if a != b)
        streak = 0
        for flag in reversed(present):
            if not flag:
                break
            streak += 1
        seen = [i for i, flag in enumerate(present) if flag]
        latest = next((f for f in reports[-1]["findings"]
                       if f["id"] == fid), None)
        ever = [f for rep in reports for f in rep["findings"]
                if f["id"] == fid]
        if transitions >= 2:
            kind = "flapping"
        elif len(seen) == total:
            kind = "persistent"
        elif not present[-1]:
            kind = "resolved"
        elif seen[0] == total - 1:
            kind = "new"
        else:
            kind = "emerging"
        records.append({
            "id": fid,
            "kind": kind,
            "present": len(seen),
            "screens": total,
            "first_seen": reports[seen[0]]["screened_at"],
            "last_seen": reports[seen[-1]]["screened_at"],
            "present_in_latest": present[-1],
            "latest_streak": streak,
            "transitions": transitions,
            "auto_reject_ever": any(f["auto_reject"] for f in ever),
            "auto_reject_current": bool(latest and latest["auto_reject"]),
            "latest_severity": latest["severity"] if latest else None,
            "latest_points": latest["points"] if latest else None,
        })
    records.sort(key=lambda r: (not r["present_in_latest"],
                                not r["auto_reject_ever"],
                                -r["transitions"], r["id"]))
    return records


def _mint_history(mint: str, reports: list) -> dict:
    for rep in reports:
        if "screened_at" not in rep:
            raise ValueError(
                f"history: a report for {mint} has no screened_at — "
                "screens cannot be ordered; re-screen with --json "
                "(0.4.0+)")
    reports = sorted(reports,
                     key=lambda r: _parse_screened_at(r["screened_at"],
                                                      mint))
    stamps = [rep["screened_at"] for rep in reports]
    if len(set(stamps)) != len(stamps):
        raise ValueError(
            f"history: duplicate screened_at for {mint} — screen order "
            "is ambiguous, refusing to guess")
    scores = [rep["risk_score"] for rep in reports]
    verdicts = [rep["verdict"] for rep in reports]
    findings = _finding_history(reports)
    metrics = {}
    for field in METRIC_FIELDS:
        values = [rep[field] for rep in reports
                  if isinstance(rep.get(field), (int, float))
                  and not isinstance(rep.get(field), bool)]
        if values:
            metrics[field] = {"first": values[0], "last": values[-1],
                              "delta": values[-1] - values[0],
                              "recorded": len(values)}
    return {
        "mint": mint,
        "screens": len(reports),
        "first_screened_at": stamps[0],
        "last_screened_at": stamps[-1],
        "verdicts": verdicts,
        "current_verdict": verdicts[-1],
        "worst_verdict": max(verdicts, key=_VERDICT_RANK.__getitem__),
        "verdict_changes": sum(1 for a, b in zip(verdicts, verdicts[1:])
                               if a != b),
        "scores": scores,
        "score_first": scores[0],
        "score_last": scores[-1],
        "score_delta": scores[-1] - scores[0],
        "score_min": min(scores),
        "score_max": max(scores),
        "direction": (compare_reports(reports[0], reports[-1])["direction"]
                      if len(reports) > 1 else "single-screen"),
        "findings": findings,
        "auto_reject": {
            "ever": sorted(r["id"] for r in findings
                           if r["auto_reject_ever"]),
            "current": sorted(r["id"] for r in findings
                              if r["auto_reject_current"]),
            "resolved": sorted(r["id"] for r in findings
                               if r["auto_reject_ever"]
                               and not r["auto_reject_current"]),
        },
        "metrics": metrics,
    }


def build_history(reports: list) -> dict:
    """Group validated reports by mint and summarize each mint's trend.

    Pure: input reports are not mutated. Mints are ordered worst
    current verdict first, then by latest score descending.
    """
    if not reports:
        raise ValueError("history: no reports given")
    by_mint: dict = {}
    for rep in reports:
        by_mint.setdefault(rep["mint"], []).append(rep)
    mints = [_mint_history(mint, reps) for mint, reps in by_mint.items()]
    mints.sort(key=lambda m: (-_VERDICT_RANK[m["current_verdict"]],
                              -m["score_last"], m["mint"]))
    return {"mints": mints,
            "summary": {"mints": len(mints),
                        "reports": sum(m["screens"] for m in mints)}}


def format_history_text(history: dict) -> str:
    """Human-readable trend per mint; flapping/persistent named plainly."""
    lines = [f"SCREEN HISTORY — {history['summary']['reports']} reports, "
             f"{history['summary']['mints']} mint(s)"]
    for mint in history["mints"]:
        lines.append("")
        lines.append(f"{mint['mint']} — {mint['screens']} screen(s), "
                     f"{mint['first_screened_at']} -> "
                     f"{mint['last_screened_at']}")
        lines.append(
            f"  VERDICT: {' -> '.join(mint['verdicts'])} "
            f"(worst {mint['worst_verdict']}, "
            f"{mint['verdict_changes']} change(s)) | "
            f"SCORE: {' -> '.join(str(s) for s in mint['scores'])} "
            f"({mint['score_delta']:+d}, range "
            f"{mint['score_min']}-{mint['score_max']}) | "
            f"DIRECTION: {mint['direction']}")
        auto = mint["auto_reject"]
        lines.append(f"  AUTO-REJECT ever: {', '.join(auto['ever']) or 'none'}"
                     f" | current: {', '.join(auto['current']) or 'none'}"
                     f" | resolved: {', '.join(auto['resolved']) or 'none'}")
        lines.append(f"  FINDINGS ({len(mint['findings'])}):")
        for rec in mint["findings"]:
            lines.append(
                f"    [{rec['kind']}] {rec['id']} — present "
                f"{rec['present']}/{rec['screens']}, latest streak "
                f"{rec['latest_streak']}, transitions "
                f"{rec['transitions']}"
                + (" AUTO-REJECT" if rec["auto_reject_current"] else ""))
        if not mint["findings"]:
            lines.append("    none")
        if mint["metrics"]:
            lines.append("  METRICS (first -> last recorded):")
            for field, values in mint["metrics"].items():
                lines.append(f"    {field}: {values['first']} -> "
                             f"{values['last']} ({values['delta']:+g}, "
                             f"recorded {values['recorded']}x)")
    lines.append("")
    lines.append("A clean latest screen does not erase an auto-reject that "
                 "appeared before; flapping usually means a data source "
                 "is intermittently unreadable, not that a risk resolved.")
    return "\n".join(lines)


def format_history_json(history: dict) -> str:
    return json.dumps(history, indent=2, default=str, sort_keys=True)
