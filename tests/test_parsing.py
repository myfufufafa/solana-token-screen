"""Tests for source parsers and report formatting — fixtures only."""

import json
import unittest

from solana_token_screen.report import format_json, format_text
from solana_token_screen.scoring import analyze
from solana_token_screen.sources import (
    parse_rugcheck_report,
    pick_pair,
    program_name,
    top_holders_pct,
)
from test_scoring import base


class TestParsing(unittest.TestCase):
    def test_parse_rugcheck_report(self):
        raw = {
            "topHolders": [{"pct": 40.0}, {"pct": 5.0}, {"pct": 3.0}],
            "risks": [{"name": "Creator history of rugged tokens"},
                      {"name": "Low Liquidity"}],
            "score_normalised": 88,
        }
        parsed = parse_rugcheck_report(raw)
        self.assertEqual(parsed["top10_pct"], 48.0)
        self.assertEqual(parsed["largest_pct"], 40.0)
        self.assertTrue(parsed["creator_rugged"])
        self.assertIn("Low Liquidity", parsed["risks"])

    def test_parse_rugcheck_report_error_returns_none(self):
        self.assertIsNone(parse_rugcheck_report({"error": "not found"}))
        self.assertIsNone(parse_rugcheck_report(None))

    def test_parse_rugcheck_empty_top_holders_is_unknown(self):
        parsed = parse_rugcheck_report({"topHolders": [], "risks": []})
        self.assertIsNone(parsed["top10_pct"])
        self.assertIsNone(parsed["largest_pct"])

    def test_pick_pair_prefers_base_token(self):
        mint = "MINT1111111111111111111111111111111111"
        quote_pair = {"dexId": "raydium", "liquidity": {"usd": 999999},
                      "baseToken": {"address": "OTHER", "symbol": "PUMP"}}
        base_pair = {"dexId": "pumpswap", "liquidity": {"usd": 100},
                     "baseToken": {"address": mint, "symbol": "USDC"}}
        self.assertEqual(pick_pair([quote_pair, base_pair], mint), base_pair)
        self.assertIsNone(pick_pair([], mint))

    def test_top_holders_pct_excludes_largest(self):
        holders = [("curve", 900.0), ("a", 30.0), ("b", 20.0),
                   ("c", 10.0)] + [("x%d" % i, 1.0) for i in range(6)]
        # supply 1000; top-10 ex-largest = 30+20+10+6*1 = 66 -> 6.6%
        self.assertAlmostEqual(top_holders_pct(holders, 1000.0), 6.6)

    def test_top_holders_pct_none_on_missing_data(self):
        self.assertIsNone(top_holders_pct(None, 1000.0))
        self.assertIsNone(top_holders_pct([], 1000.0))
        self.assertIsNone(top_holders_pct([("a", 1.0)], 0))

    def test_program_name(self):
        self.assertEqual(
            program_name("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
            "SPL Token")
        self.assertEqual(
            program_name("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
            "Token-2022")
        self.assertEqual(program_name("nonsense"), "UNKNOWN")


class TestReport(unittest.TestCase):
    def test_format_text_has_spec_sections(self):
        text = format_text(base())
        for section in ("TOKEN:", "CONTRACT ADDRESS:", "NETWORK: Solana",
                        "MINT AUTHORITY:", "FREEZE AUTHORITY:",
                        "TOP 10 HOLDERS:", "DEV WALLET:", "LIQUIDITY:",
                        "LIQUIDITY STATUS:", "BUY/SELL TEST:",
                        "HONEYPOT INDICATOR:", "RUG PULL INDICATOR:",
                        "RISK SCORE:", "FINAL STATUS:"):
            self.assertIn(section, text)

    def test_format_json_round_trips(self):
        report = base()
        parsed = json.loads(format_json(report))
        self.assertEqual(parsed["verdict"], report["verdict"])
        self.assertEqual(parsed["risk_score"], report["risk_score"])


if __name__ == "__main__":
    unittest.main()
