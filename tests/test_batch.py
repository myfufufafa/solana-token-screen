"""Batch screening tests — fully offline, screen_fn injected."""

import json
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from solana_token_screen.batch import (  # noqa: E402
    MAX_MINTS, format_batch_json, format_batch_text, is_mint_shaped,
    parse_mint_list, run_batch,
)

USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
WSOL = "So11111111111111111111111111111111111111112"
FAKE = "11111111111111111111111111111111"  # system program, mint-shaped


def report(mint, verdict="GREEN", score=10, auto=None):
    return {"mint": mint, "symbol": "TKN", "verdict": verdict,
            "risk_score": score, "auto_reject": auto or [],
            "findings": []}


class TestParseMintList(unittest.TestCase):
    def test_comments_blanks_and_order(self):
        mints, dup = parse_mint_list(
            f"# watchlist\n\n{USDC}  # stable\n{WSOL}\n")
        self.assertEqual(mints, [USDC, WSOL])
        self.assertEqual(dup, 0)

    def test_duplicates_skipped_and_counted(self):
        mints, dup = parse_mint_list(f"{USDC}\n{WSOL}\n{USDC}\n{USDC}\n")
        self.assertEqual(mints, [USDC, WSOL])
        self.assertEqual(dup, 2)

    def test_bad_line_names_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 3"):
            parse_mint_list(f"{USDC}\n{WSOL}\nnot-a-mint\n")

    def test_base58_excluded_chars_rejected(self):
        for bad in ("0" * 40, "O" * 40, "I" * 40, "l" * 40):
            self.assertFalse(is_mint_shaped(bad))
            with self.assertRaises(ValueError):
                parse_mint_list(bad)

    def test_too_short_and_too_long_rejected(self):
        self.assertFalse(is_mint_shaped("1" * 31))
        self.assertFalse(is_mint_shaped("1" * 45))
        self.assertTrue(is_mint_shaped(FAKE))

    def test_empty_list_rejected(self):
        with self.assertRaisesRegex(ValueError, "no mints"):
            parse_mint_list("# only comments\n\n")

    def test_over_cap_rejected(self):
        # 51 unique mint-shaped strings (vary last chars in base58).
        lines = []
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        for i in range(MAX_MINTS + 1):
            lines.append("1" * 30 + alphabet[i // 58] + alphabet[i % 58])
        with self.assertRaisesRegex(ValueError, "too large"):
            parse_mint_list("\n".join(lines))


class TestRunBatch(unittest.TestCase):
    def test_summary_counts_and_highest_risk(self):
        data = {USDC: report(USDC, "GREEN", 10),
                WSOL: report(WSOL, "RED", 90, auto=["mint authority"]),
                FAKE: report(FAKE, "YELLOW", 50)}
        batch = run_batch([USDC, WSOL, FAKE], data.__getitem__, workers=1)
        s = batch["summary"]
        self.assertEqual(s["screened"], 3)
        self.assertEqual(s["errors"], 0)
        self.assertEqual(s["verdicts"],
                         {"GREEN": 1, "YELLOW": 1, "RED": 1})
        self.assertEqual(s["auto_reject_mints"], 1)
        self.assertEqual(s["highest_risk"]["mint"], WSOL)

    def test_error_isolated_in_input_position(self):
        def flaky(mint):
            if mint == WSOL:
                raise RuntimeError("rpc down")
            return report(mint)
        batch = run_batch([USDC, WSOL, FAKE], flaky, workers=2)
        self.assertEqual([r["mint"] for r in batch["results"]],
                         [USDC, WSOL, FAKE])
        self.assertEqual(batch["results"][1]["error"], "rpc down")
        self.assertEqual(batch["summary"]["screened"], 2)
        self.assertEqual(batch["summary"]["errors"], 1)

    def test_malformed_report_is_error_not_crash(self):
        for bad in (None, {}, {"verdict": "MAYBE", "risk_score": 1},
                    {"verdict": "GREEN", "risk_score": True},
                    {"verdict": "GREEN"}):
            batch = run_batch([USDC], lambda m, b=bad: b, workers=1)
            self.assertEqual(batch["summary"]["errors"], 1, bad)
            self.assertIn("malformed", batch["results"][0]["error"])

    def test_input_order_kept_under_concurrency(self):
        mints = [USDC, WSOL, FAKE]
        delays = {USDC: 0.05, WSOL: 0.01, FAKE: 0.0}

        def slow(mint):
            time.sleep(delays[mint])
            return report(mint, score=mints.index(mint))
        batch = run_batch(mints, slow, workers=3)
        self.assertEqual([r["risk_score"] for r in batch["results"]],
                         [0, 1, 2])

    def test_concurrency_is_bounded(self):
        lock = threading.Lock()
        state = {"now": 0, "peak": 0}

        def tracked(mint):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.02)
            with lock:
                state["now"] -= 1
            return report(mint)
        run_batch([USDC, WSOL, FAKE, USDC + "1"], tracked, workers=2)
        self.assertLessEqual(state["peak"], 2)

    def test_workers_validated(self):
        for bad in (0, 5, -1, True, "2", 2.0):
            with self.assertRaises(ValueError, msg=repr(bad)):
                run_batch([USDC], report, workers=bad)

    def test_empty_and_oversized_batch_rejected(self):
        with self.assertRaises(ValueError):
            run_batch([], report)
        with self.assertRaises(ValueError):
            run_batch([USDC] * (MAX_MINTS + 1), report)

    def test_duplicates_skipped_carried_through(self):
        batch = run_batch([USDC], report, workers=1, duplicates_skipped=3)
        self.assertEqual(batch["duplicates_skipped"], 3)
        self.assertIn("3 duplicate(s) skipped", format_batch_text(batch))

    def test_text_and_json_formats(self):
        def flaky(mint):
            if mint == WSOL:
                raise RuntimeError("boom")
            return report(mint, "RED", 88, auto=["x"])
        batch = run_batch([USDC, WSOL], flaky, workers=1)
        text = format_batch_text(batch)
        self.assertIn("ERROR", text)
        self.assertIn("screened 1/2", text)
        self.assertIn("Highest risk", text)
        parsed = json.loads(format_batch_json(batch))
        self.assertEqual(parsed["summary"]["errors"], 1)
        self.assertEqual(parsed["results"][0]["verdict"], "RED")


if __name__ == "__main__":
    unittest.main()
