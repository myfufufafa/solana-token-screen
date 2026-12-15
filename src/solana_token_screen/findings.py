"""Structured, machine-readable findings with two-stage verification.

Every flag / auto-reject / UNKNOWN the scorer produces is also emitted as
a canonical finding dict, so downstream tools (CI gates, dashboards,
other agents) never have to parse human sentences:

    {"id", "severity", "category", "title", "points", "auto_reject",
     "evidence": {"source", "observed"},
     "verification": {"status", "detail"}}

Verification is two-stage, modelled on security-audit practice
(detection, then an independent corroboration pass):

- stage 1 (detection): a rule fires on one source's data;
- stage 2 (corroboration): where a second, independent source can speak
  to the same fact, the finding is marked ``confirmed`` (sources agree)
  or ``contradicted`` (they disagree — surfaced, never silently dropped
  or averaged away). Where no second source exists the status is
  ``single-source``; where the underlying data could not be read at all
  it is ``unknown``.

A contradicted finding keeps its points and severity: disagreement
between sources is itself risk information, and quietly downgrading it
would hide exactly the case a human should look at. The verdict and
risk score are unchanged from the pre-findings scorer; ``auto_reject``
and ``flags`` in the report are now *derived* from the findings, so the
human text and the machine record can never drift apart.
"""

from __future__ import annotations

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

VERIFICATION_STATUSES = ("confirmed", "single-source", "contradicted",
                         "unknown")

CATEGORIES = ("contract", "holders", "creator", "insiders", "sellability",
              "liquidity", "market", "data")

_REQUIRED_KEYS = frozenset({
    "id", "severity", "category", "title", "points", "auto_reject",
    "evidence", "verification",
})


def severity_for(points: int, auto_reject: bool) -> str:
    """Map a rule's score contribution to a severity band."""
    if auto_reject:
        return "critical"
    if points >= 15:
        return "high"
    if points >= 8:
        return "medium"
    if points > 0:
        return "low"
    return "info"


def make_finding(finding_id: str, category: str, title: str, *,
                 points: int = 0, auto_reject: bool = False,
                 source: str, observed,
                 verification_status: str = "single-source",
                 verification_detail: str = "",
                 severity: str | None = None) -> dict:
    """Build one canonical finding dict (validated before return).

    ``severity`` may escalate above the points band (e.g. unreadable
    core data scores 0 points but is critical); it may never downgrade
    below it — validation enforces that.
    """
    finding = {
        "id": finding_id,
        "severity": severity or severity_for(points, auto_reject),
        "category": category,
        "title": title,
        "points": points,
        "auto_reject": bool(auto_reject),
        "evidence": {"source": source, "observed": observed},
        "verification": {"status": verification_status,
                         "detail": verification_detail},
    }
    validate_finding(finding)
    return finding


def validate_finding(finding) -> None:
    """Fail closed on any malformed finding (schema drift = bug)."""
    if not isinstance(finding, dict):
        raise ValueError(f"finding is not a dict: {type(finding).__name__}")
    keys = set(finding)
    if keys != _REQUIRED_KEYS:
        raise ValueError(
            f"finding keys {sorted(keys)} != {sorted(_REQUIRED_KEYS)}")
    if not isinstance(finding["id"], str) or not finding["id"]:
        raise ValueError("finding id must be a non-empty string")
    if finding["severity"] not in SEVERITIES:
        raise ValueError(f"unknown severity: {finding['severity']!r}")
    if finding["category"] not in CATEGORIES:
        raise ValueError(f"unknown category: {finding['category']!r}")
    if not isinstance(finding["title"], str) or not finding["title"]:
        raise ValueError("finding title must be a non-empty string")
    points = finding["points"]
    if not isinstance(points, int) or isinstance(points, bool) \
            or points < 0:
        raise ValueError(f"finding points must be int >= 0: {points!r}")
    if not isinstance(finding["auto_reject"], bool):
        raise ValueError("finding auto_reject must be bool")
    floor = severity_for(points, finding["auto_reject"])
    if _SEVERITY_RANK[finding["severity"]] < _SEVERITY_RANK[floor]:
        raise ValueError(
            f"severity {finding['severity']!r} below floor {floor!r} "
            f"for points={points} auto_reject={finding['auto_reject']}")
    evidence = finding["evidence"]
    if not isinstance(evidence, dict) \
            or set(evidence) != {"source", "observed"} \
            or not isinstance(evidence["source"], str) \
            or not evidence["source"]:
        raise ValueError("finding evidence must be {source, observed}")
    verification = finding["verification"]
    if not isinstance(verification, dict) \
            or set(verification) != {"status", "detail"} \
            or verification["status"] not in VERIFICATION_STATUSES \
            or not isinstance(verification["detail"], str):
        raise ValueError(
            "finding verification must be {status, detail} with a "
            f"known status, got {verification!r}")


def validate_findings(findings) -> None:
    """Validate a finding list: schema per item, ids unique."""
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    seen = set()
    for finding in findings:
        validate_finding(finding)
        if finding["id"] in seen:
            raise ValueError(f"duplicate finding id: {finding['id']!r}")
        seen.add(finding["id"])


def summarize(findings) -> dict:
    """Counts recomputed from the list itself (never trusted from input)."""
    validate_findings(findings)
    by_severity = {name: 0 for name in SEVERITIES}
    by_verification = {name: 0 for name in VERIFICATION_STATUSES}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_verification[finding["verification"]["status"]] += 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_verification": by_verification,
        "auto_reject": sum(1 for f in findings if f["auto_reject"]),
        "points": sum(f["points"] for f in findings),
    }


def meets_threshold(findings, threshold: str) -> bool:
    """True if any finding is at or above ``threshold`` severity.

    Backs the CLI ``--fail-on`` gate: a pipeline can fail closed on
    e.g. ``--fail-on high`` without parsing the human report.
    """
    if threshold not in _SEVERITY_RANK:
        raise ValueError(f"unknown severity threshold: {threshold!r}")
    validate_findings(findings)
    floor = _SEVERITY_RANK[threshold]
    return any(_SEVERITY_RANK[f["severity"]] >= floor for f in findings)
