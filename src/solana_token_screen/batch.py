"""Batch screening: many mints, bounded concurrency, honest coverage.

Design pattern, rewritten from the data-gateway discipline of
``HKUDS/Vibe-Trading`` (MIT): a local gateway with *bounded concurrency*
and responses that carry explicit coverage/freshness instead of silently
partial data. Applied here, as our own decisions:

1. **Preflight before any fetch.** The whole mint list is validated
   first (base58 shape, size cap). One bad line rejects the batch with
   its line number — no half-screened list, no requests wasted on a
   typo discovered at mint 40.
2. **Bounded concurrency.** At most ``MAX_WORKERS`` screens run at once
   (default 2). The three upstream APIs are free and rate-limited;
   unbounded fan-out would turn a watchlist into a self-inflicted 429
   storm, and a 429 here degrades a source to UNKNOWN — i.e. it makes
   verdicts *less* trustworthy, not just slower.
3. **Coverage is stated, never implied.** The summary counts verdicts,
   errors and skipped duplicates separately. A mint whose screen raised
   is an explicit ``error`` entry in its input position — never dropped,
   never counted as screened. Results always come back in input order,
   however the workers finished.
4. **Duplicates are screened once** (first occurrence wins) and the
   number skipped is reported, so the count screened can be reconciled
   against the count listed.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

MAX_MINTS = 50
MAX_WORKERS = 4
DEFAULT_WORKERS = 2

# Solana public keys are base58 (no 0, O, I, l), 32-44 chars for a
# 32-byte key. This is a shape preflight, not proof the account exists —
# existence is what the screen itself reports (core UNKNOWN -> RED).
_MINT_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def is_mint_shaped(text: str) -> bool:
    return bool(_MINT_RE.match(text))


def parse_mint_list(text: str) -> tuple[list[str], int]:
    """Parse a batch file: one mint per line, ``#`` comments, blanks ok.

    Returns ``(mints, duplicates_skipped)`` with first-occurrence order.
    Raises ``ValueError`` naming the offending line for any line that is
    not mint-shaped, for an empty list, or past ``MAX_MINTS`` unique
    mints — all before a single fetch happens.
    """
    mints: list[str] = []
    seen: set[str] = set()
    duplicates = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not is_mint_shaped(line):
            raise ValueError(
                f"line {lineno}: not a Solana mint address: {line!r}")
        if line in seen:
            duplicates += 1
            continue
        seen.add(line)
        mints.append(line)
        if len(mints) > MAX_MINTS:
            raise ValueError(
                f"batch too large: more than {MAX_MINTS} unique mints "
                f"(line {lineno}); split the list")
    if not mints:
        raise ValueError("batch file contains no mints")
    return mints, duplicates


def _validate_workers(workers: int) -> int:
    if isinstance(workers, bool) or not isinstance(workers, int):
        raise ValueError("workers must be an integer")
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(
            f"workers must be between 1 and {MAX_WORKERS} "
            f"(bounded concurrency protects the free upstream APIs)")
    return workers


def run_batch(mints: list[str],
              screen_fn: Callable[[str], dict],
              workers: int = DEFAULT_WORKERS,
              duplicates_skipped: int = 0) -> dict:
    """Screen every mint; return results in input order plus a summary.

    ``screen_fn`` is injected so tests run offline. A screen that raises,
    or returns a report without ``verdict``/``risk_score``, becomes an
    explicit error entry — the batch itself never crashes on one mint.
    """
    _validate_workers(workers)
    if not mints:
        raise ValueError("batch contains no mints")
    if len(mints) > MAX_MINTS:
        raise ValueError(f"batch too large: more than {MAX_MINTS} mints")

    def one(mint: str) -> dict:
        try:
            report = screen_fn(mint)
        except Exception as exc:  # noqa: BLE001 - per-mint isolation
            return {"mint": mint, "error": str(exc) or type(exc).__name__}
        if (not isinstance(report, dict)
                or report.get("verdict") not in ("GREEN", "YELLOW", "RED")
                or not isinstance(report.get("risk_score"), (int, float))
                or isinstance(report.get("risk_score"), bool)):
            return {"mint": mint,
                    "error": "screen returned a malformed report"}
        return report

    if workers == 1 or len(mints) == 1:
        results = [one(m) for m in mints]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            # map preserves input order regardless of completion order.
            results = list(pool.map(one, mints))

    verdicts = {"GREEN": 0, "YELLOW": 0, "RED": 0}
    errors = 0
    auto_reject_mints = 0
    highest = None
    for entry in results:
        if "error" in entry:
            errors += 1
            continue
        verdicts[entry["verdict"]] += 1
        if entry.get("auto_reject"):
            auto_reject_mints += 1
        if highest is None or entry["risk_score"] > highest["risk_score"]:
            highest = {"mint": entry["mint"],
                       "risk_score": entry["risk_score"],
                       "verdict": entry["verdict"]}
    return {
        "count": len(mints),
        "duplicates_skipped": duplicates_skipped,
        "summary": {
            "screened": len(mints) - errors,
            "errors": errors,
            "verdicts": verdicts,
            "auto_reject_mints": auto_reject_mints,
            "highest_risk": highest,
        },
        "results": results,
    }


def format_batch_text(batch: dict) -> str:
    lines = [f"BATCH SCREEN — {batch['count']} mint(s)"
             + (f", {batch['duplicates_skipped']} duplicate(s) skipped"
                if batch["duplicates_skipped"] else "")]
    for entry in batch["results"]:
        mint = entry["mint"]
        short = f"{mint[:6]}…{mint[-4:]}"
        if "error" in entry:
            lines.append(f"  ERROR   {short}  {entry['error']}")
            continue
        symbol = entry.get("symbol") or "?"
        rejects = len(entry.get("auto_reject") or [])
        lines.append(
            f"  {entry['verdict']:<7} {short}  {symbol:<12} "
            f"score {entry['risk_score']:>5}  auto-reject {rejects}")
    s = batch["summary"]
    v = s["verdicts"]
    lines.append(
        f"Summary: screened {s['screened']}/{batch['count']} "
        f"(GREEN {v['GREEN']}, YELLOW {v['YELLOW']}, RED {v['RED']}), "
        f"errors {s['errors']}, auto-reject mints "
        f"{s['auto_reject_mints']}")
    if s["highest_risk"]:
        h = s["highest_risk"]
        lines.append(f"Highest risk: {h['mint']} "
                     f"({h['verdict']} {h['risk_score']})")
    lines.append("GREEN = worth further analysis, NOT a safety "
                 "guarantee and NOT a buy signal.")
    return "\n".join(lines)


def format_batch_json(batch: dict) -> str:
    return json.dumps(batch, indent=2, ensure_ascii=False, default=str)
