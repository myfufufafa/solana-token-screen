"""CLI: screen one Solana token mint. Read-only, no keys, no transactions.

Usage:
    python -m solana_token_screen.cli <MINT>
    python -m solana_token_screen.cli <MINT> --json
    python -m solana_token_screen.cli <MINT> --rpc-url https://...
    python -m solana_token_screen.cli --compare BEFORE.json AFTER.json
    python -m solana_token_screen.cli --batch mints.txt [--workers 2]
    python -m solana_token_screen.cli --history screens/   (saved reports)

Exit code is 0 on a completed screen (even for RED), unless
``--fail-on SEVERITY`` is given and a finding meets that severity —
then 3, so pipelines can gate on findings without parsing text.
2 on usage errors, 1 when the screen itself could not run at all.
Batch mode: 3 when the gate trips on any mint, else 1 when any mint
errored (partial coverage), else 0. The mint list is validated whole
before the first fetch.
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone

from . import __version__
from .batch import (DEFAULT_WORKERS, MAX_WORKERS, format_batch_json,
                    format_batch_text, parse_mint_list, run_batch)
from .compare import (compare_reports, format_compare_json,
                      format_compare_text, load_report)
from .constants import DEFAULT_RPC_URL
from .history import (build_history, format_history_json,
                      format_history_text, load_history_dir)
from .findings import SEVERITIES, meets_threshold
from .report import format_json, format_text
from .scoring import analyze
from .sources import (
    fetch_mint_info,
    fetch_pair_stats,
    fetch_rugcheck,
    fetch_top_holders,
    top_holders_pct,
)


def screen(mint: str, rpc_url: str = DEFAULT_RPC_URL) -> dict:
    """Fetch all three sources and score. Never raises for missing data."""
    mint_info = fetch_mint_info(mint, rpc_url)
    rugcheck, rugcheck_raw = fetch_rugcheck(mint)
    pair_stats = fetch_pair_stats(mint)
    holders_pct = None
    if mint_info is not None:
        try:
            supply_ui = mint_info["supply"] / (10 ** (mint_info["decimals"] or 0))
            holders_pct = top_holders_pct(fetch_top_holders(mint, rpc_url),
                                          supply_ui)
        except Exception:
            holders_pct = None
    return analyze(mint, mint_info, rugcheck, rugcheck_raw,
                   pair_stats, holders_pct)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="solana-token-screen",
        description="Read-only security screen for a Solana token mint.")
    parser.add_argument("mint", nargs="?", default=None,
                        help="token mint address (omit with --compare)")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"),
                        default=None,
                        help="diff two saved --json reports of the same "
                             "mint (offline, no fetching)")
    parser.add_argument("--compare-format", choices=("text", "json"),
                        default="text",
                        help="compare output format (default: text)")
    parser.add_argument("--batch", metavar="FILE", default=None,
                        help="screen every mint in FILE (one per line, "
                             "# comments ok, max 50 unique)")
    parser.add_argument("--batch-format", choices=("text", "json"),
                        default="text",
                        help="batch output format (default: text)")
    parser.add_argument("--history", metavar="DIR", default=None,
                        help="trend across saved --json reports in DIR "
                             "(offline; grouped by mint, persistent / "
                             "flapping findings)")
    parser.add_argument("--history-format", choices=("text", "json"),
                        default="text",
                        help="history output format (default: text)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help="batch concurrency, 1-"
                             f"{MAX_WORKERS} (default: {DEFAULT_WORKERS}; "
                             "bounded to protect the free upstream APIs)")
    parser.add_argument("--rpc-url", default=DEFAULT_RPC_URL,
                        help="Solana JSON-RPC endpoint "
                             f"(default: {DEFAULT_RPC_URL})")
    parser.add_argument("--json", action="store_true",
                        help="print the machine-readable JSON report")
    parser.add_argument("--fail-on", choices=SEVERITIES, default=None,
                        metavar="SEVERITY",
                        help="exit 3 if any finding is at or above this "
                             "severity (info|low|medium|high|critical)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}")
    modes = [bool(args.mint), bool(args.compare), bool(args.batch),
             bool(args.history)]
    if sum(modes) > 1:
        parser.error("mint, --compare, --batch and --history are "
                     "mutually exclusive")
    if args.history and args.fail_on:
        parser.error("--fail-on does not apply to --history (it is a "
                     "trend report, not a gate)")
    if args.history:
        try:
            history = build_history(load_history_dir(args.history))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(format_history_json(history)
              if args.history_format == "json"
              else format_history_text(history))
        return 0
    if args.batch:
        try:
            with open(args.batch, encoding="utf-8") as fh:
                mints, duplicates = parse_mint_list(fh.read())
        except OSError as exc:
            print(f"error: cannot read batch file: {exc}",
                  file=sys.stderr)
            return 1
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        def screen_one(mint: str) -> dict:
            report = screen(mint, args.rpc_url)
            report["screened_at"] = datetime.now(timezone.utc).isoformat(
                timespec="seconds")
            return report

        try:
            batch = run_batch(mints, screen_one, workers=args.workers,
                              duplicates_skipped=duplicates)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(format_batch_json(batch) if args.batch_format == "json"
              else format_batch_text(batch))
        if args.fail_on and any(
                meets_threshold(entry.get("findings") or [], args.fail_on)
                for entry in batch["results"] if "error" not in entry):
            print(f"gate: finding at or above {args.fail_on!r} severity",
                  file=sys.stderr)
            return 3
        return 1 if batch["summary"]["errors"] else 0
    if args.compare:
        if args.mint:
            parser.error("mint and --compare are mutually exclusive")
        try:
            diff = compare_reports(load_report(args.compare[0], "before"),
                                   load_report(args.compare[1], "after"))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(format_compare_json(diff) if args.compare_format == "json"
              else format_compare_text(diff))
        return 0
    if not args.mint:
        parser.error("mint is required unless --compare, --batch or "
                     "--history is given")

    stamp = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime())
    try:
        report = screen(args.mint, args.rpc_url)
    except Exception as exc:  # noqa: BLE001 - screen must not crash
        print(f"screen failed: {exc}", file=sys.stderr)
        return 1
    report["screened_at"] = datetime.now(timezone.utc).isoformat(
        timespec="seconds")
    if args.json:
        print(format_json(report))
    else:
        print(f"SOLANA TOKEN SECURITY SCREEN — {stamp}")
        print("Sources: Solana RPC + Dexscreener + RugCheck (free, no key).")
        print("GREEN = worth further analysis, NOT a safety guarantee "
              "and NOT a buy signal.")
        print(format_text(report))
    if args.fail_on and meets_threshold(report.get("findings") or [],
                                        args.fail_on):
        print(f"gate: finding at or above {args.fail_on!r} severity",
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
