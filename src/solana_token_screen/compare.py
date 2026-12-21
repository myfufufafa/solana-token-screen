"""Compare two saved screens of the same mint (re-screen audit trail).

A single screen is a snapshot; the question a holder actually asks on a
re-screen is "what changed?" — did an auto-reject appear, did holder
concentration creep up, did a core UNKNOWN resolve? This module diffs
two JSON reports produced by ``--json`` and answers exactly that,
offline, with no fetching.

Provenance discipline (fail closed, never guess):

- Both reports must name the same mint; comparing two different tokens
  is meaningless and is rejected, not diffed.
- Findings are re-validated with the canonical schema, and a stored
  ``findings_summary`` / ``risk_score`` / derived legacy lists that
  disagree with the findings list are rejected as drift — a hand-edited
  or corrupted report must not produce a confident-looking diff.
  (``risk_score`` is capped at 100 by the scorer, so it must equal
  ``min(100, sum(points))``.)
- If both reports carry ``screened_at`` (ISO-8601, added by the CLI),
  an "after" report older than the "before" report is rejected:
  reversed arguments would invert every added/resolved finding.
- Direction is reported honestly: verdict and score can move opposite
  ways (an auto-reject resolves while points rise) — that is
  ``mixed``, never rounded to "improved".
"""

from __future__ import annotations

import json
from datetime import datetime

from .findings import summarize, validate_findings

VERDICTS = ("GREEN", "YELLOW", "RED")
_VERDICT_RANK = {name: rank for rank, name in enumerate(VERDICTS)}

# Numeric report fields worth a delta when both sides recorded them.
METRIC_FIELDS = (
    "mcap", "vol24", "total_holders", "top10_total_pct",
    "top10_largest_pct", "top10_ex_largest_pct", "rugcheck_score",
    "insider_networks", "insiders_detected", "dev_balance",
)


def _derived_lists(findings: list) -> dict:
    """Legacy lists exactly as the scorer derives them from findings."""
    return {
        "auto_reject": [f["title"] for f in findings if f["auto_reject"]],
        "flags": [f["title"] for f in findings
                  if not f["auto_reject"] and f["category"] != "data"],
        "unknown_core": [f["title"] for f in findings
                         if f["category"] == "data"
                         and f["verification"]["detail"] == "core data"],
        "unknown_secondary": [f["title"] for f in findings
                              if f["category"] == "data"
                              and f["verification"]["detail"]
                              == "secondary data"],
    }


def _parse_screened_at(value, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label}: screened_at must be an ISO-8601 string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"{label}: screened_at is not ISO-8601: {value!r}") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{label}: screened_at must carry a timezone")
    return parsed


def validate_report(report, label: str = "report") -> dict:
    """Validate one saved JSON report; return it unchanged or raise."""
    if not isinstance(report, dict):
        raise ValueError(f"{label}: report is not a JSON object")
    mint = report.get("mint")
    if not isinstance(mint, str) or not mint:
        raise ValueError(f"{label}: mint must be a non-empty string "
                         "(compare needs full --json reports)")
    if report.get("verdict") not in VERDICTS:
        raise ValueError(f"{label}: verdict must be one of {VERDICTS}, "
                         f"got {report.get('verdict')!r}")
    score = report.get("risk_score")
    if not isinstance(score, int) or isinstance(score, bool) \
            or not 0 <= score <= 100:
        raise ValueError(f"{label}: risk_score must be int 0-100, "
                         f"got {score!r}")
    findings = report.get("findings")
    if findings is None:
        raise ValueError(f"{label}: no findings list — reports from "
                         "before 0.3.0 cannot be compared; re-screen "
                         "with --json")
    validate_findings(findings)
    expected_score = min(100, sum(f["points"] for f in findings))
    if score != expected_score:
        raise ValueError(
            f"{label}: risk_score {score} disagrees with findings "
            f"points (expected {expected_score}) — report drift")
    summary = report.get("findings_summary")
    if summary is not None and summary != summarize(findings):
        raise ValueError(f"{label}: findings_summary disagrees with "
                         "the findings list — report drift")
    for key, expected in _derived_lists(findings).items():
        if key in report and report[key] != expected:
            raise ValueError(f"{label}: {key} disagrees with the "
                             "findings list — report drift")
    if "screened_at" in report:
        _parse_screened_at(report["screened_at"], label)
    return report


def load_report(path: str, label: str = "report") -> dict:
    """Read + validate one saved JSON report file."""
    try:
        with open(path, encoding="utf-8") as handle:
            report = json.load(handle)
    except OSError as exc:
        raise ValueError(f"{label}: cannot read {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: {path} is not valid JSON: {exc}") \
            from None
    return validate_report(report, label)


def _finding_changes(before: dict, after: dict) -> dict:
    changes = {}
    for key in ("severity", "points", "auto_reject", "title", "category"):
        if before[key] != after[key]:
            changes[key] = [before[key], after[key]]
    for key in ("status", "detail"):
        old, new = before["verification"][key], after["verification"][key]
        if old != new:
            changes[f"verification.{key}"] = [old, new]
    if before["evidence"] != after["evidence"]:
        changes["evidence"] = [before["evidence"], after["evidence"]]
    return changes


def compare_reports(before: dict, after: dict) -> dict:
    """Diff two validated reports of the same mint. Pure, deterministic."""
    validate_report(before, "before")
    validate_report(after, "after")
    if before["mint"] != after["mint"]:
        raise ValueError(
            f"mint mismatch: {before['mint']} vs {after['mint']} — "
            "compare only diffs re-screens of the same token")
    if "screened_at" in before and "screened_at" in after:
        if _parse_screened_at(after["screened_at"], "after") < \
                _parse_screened_at(before["screened_at"], "before"):
            raise ValueError(
                "after report is older than before report "
                f"({after['screened_at']} < {before['screened_at']}) — "
                "arguments reversed?")

    old = {f["id"]: f for f in before["findings"]}
    new = {f["id"]: f for f in after["findings"]}
    added = [new[fid] for fid in sorted(new.keys() - old.keys())]
    resolved = [old[fid] for fid in sorted(old.keys() - new.keys())]
    changed, unchanged = [], 0
    for fid in sorted(old.keys() & new.keys()):
        changes = _finding_changes(old[fid], new[fid])
        if changes:
            changed.append({"id": fid, "changes": changes})
        else:
            unchanged += 1

    verdict_delta = _VERDICT_RANK[after["verdict"]] \
        - _VERDICT_RANK[before["verdict"]]
    score_delta = after["risk_score"] - before["risk_score"]
    moves = {(verdict_delta > 0) - (verdict_delta < 0),
             (score_delta > 0) - (score_delta < 0)} - {0}
    if not moves:
        direction = "unchanged"
    elif moves == {1}:
        direction = "worsened"
    elif moves == {-1}:
        direction = "improved"
    else:
        direction = "mixed"

    metrics = {}
    for field in METRIC_FIELDS:
        old_v, new_v = before.get(field), after.get(field)
        if isinstance(old_v, (int, float)) and not isinstance(old_v, bool) \
                and isinstance(new_v, (int, float)) \
                and not isinstance(new_v, bool):
            metrics[field] = {"before": old_v, "after": new_v,
                              "delta": new_v - old_v}

    return {
        "mint": before["mint"],
        "screened_at": {"before": before.get("screened_at"),
                        "after": after.get("screened_at")},
        "verdict": {"before": before["verdict"], "after": after["verdict"],
                    "changed": verdict_delta != 0},
        "risk_score": {"before": before["risk_score"],
                       "after": after["risk_score"], "delta": score_delta},
        "direction": direction,
        "findings": {"added": added, "resolved": resolved,
                     "changed": changed, "unchanged": unchanged},
        "auto_reject": {
            "added": sorted(f["id"] for f in added if f["auto_reject"]),
            "resolved": sorted(f["id"] for f in resolved
                               if f["auto_reject"]),
        },
        "metrics": metrics,
    }


def _brief(finding: dict) -> str:
    return (f"[{finding['severity'].upper()}] {finding['id']} — "
            f"{finding['title']} (+{finding['points']} pts)")


def format_compare_text(diff: dict) -> str:
    """Human-readable re-screen diff; empty sections say so explicitly."""
    lines = [f"RE-SCREEN COMPARE — {diff['mint']}"]
    stamps = diff["screened_at"]
    if stamps["before"] or stamps["after"]:
        lines.append(f"SCREENED: {stamps['before'] or 'UNKNOWN'} -> "
                     f"{stamps['after'] or 'UNKNOWN'}")
    verdict, score = diff["verdict"], diff["risk_score"]
    lines.append(
        f"VERDICT: {verdict['before']} -> {verdict['after']} | "
        f"RISK SCORE: {score['before']} -> {score['after']} "
        f"({score['delta']:+d}) | DIRECTION: {diff['direction']}")
    findings = diff["findings"]
    for label, items in (("ADDED", findings["added"]),
                         ("RESOLVED", findings["resolved"])):
        lines.append(f"FINDINGS {label} ({len(items)}):")
        lines += [f"  {_brief(f)}" for f in items] or ["  none"]
    lines.append(f"FINDINGS CHANGED ({len(findings['changed'])}):")
    for entry in findings["changed"]:
        parts = "; ".join(f"{key}: {old!r} -> {new!r}"
                          for key, (old, new) in entry["changes"].items())
        lines.append(f"  {entry['id']}: {parts}")
    if not findings["changed"]:
        lines.append("  none")
    lines.append(f"FINDINGS UNCHANGED: {findings['unchanged']}")
    if diff["metrics"]:
        lines.append("METRICS:")
        for field, values in diff["metrics"].items():
            lines.append(f"  {field}: {values['before']} -> "
                         f"{values['after']} ({values['delta']:+g})")
    lines.append("A better direction is not a safety guarantee and not "
                 "a buy signal.")
    return "\n".join(lines)


def format_compare_json(diff: dict) -> str:
    return json.dumps(diff, indent=2, default=str, sort_keys=True)
