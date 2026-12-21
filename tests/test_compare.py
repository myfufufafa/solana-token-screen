"""Tests for re-screen compare (0.4.0). Fixtures only, no network."""

import copy
import json
import os
import tempfile
import unittest

from solana_token_screen.cli import main
from solana_token_screen.compare import (
    compare_reports,
    format_compare_json,
    format_compare_text,
    load_report,
    validate_report,
)
from solana_token_screen.findings import make_finding, summarize

MINT = "ExampleMint1111111111111111111111111111111"


def report(findings, verdict=None, screened_at=None, **extra):
    points = sum(f["points"] for f in findings)
    if verdict is None:
        verdict = "RED" if any(f["auto_reject"] for f in findings) \
            or points >= 61 else "YELLOW" if points >= 41 else "GREEN"
    rep = {
        "mint": MINT,
        "verdict": verdict,
        "risk_score": min(100, points),
        "findings": findings,
        "findings_summary": summarize(findings),
        "auto_reject": [f["title"] for f in findings if f["auto_reject"]],
        "flags": [f["title"] for f in findings
                  if not f["auto_reject"] and f["category"] != "data"],
        "unknown_core": [],
        "unknown_secondary": [],
    }
    if screened_at:
        rep["screened_at"] = screened_at
    rep.update(extra)
    return rep


def finding(fid, points=10, **kw):
    kw.setdefault("source", "rugcheck")
    kw.setdefault("observed", points)
    return make_finding(fid, kw.pop("category", "holders"),
                        kw.pop("title", f"{fid} title"),
                        points=points, **kw)


class CompareTests(unittest.TestCase):
    def test_identical_reports_unchanged(self):
        rep = report([finding("a"), finding("b", 20)])
        diff = compare_reports(rep, copy.deepcopy(rep))
        self.assertEqual(diff["direction"], "unchanged")
        self.assertEqual(diff["risk_score"]["delta"], 0)
        self.assertEqual(diff["findings"]["unchanged"], 2)
        self.assertEqual(diff["findings"]["added"], [])
        self.assertIn("FINDINGS ADDED (0):\n  none",
                      format_compare_text(diff))

    def test_added_and_resolved_findings_worsened(self):
        before = report([finding("old", 5)])
        after = report([finding("old", 5), finding("new-risk", 30)])
        diff = compare_reports(before, after)
        self.assertEqual([f["id"] for f in diff["findings"]["added"]],
                         ["new-risk"])
        self.assertEqual(diff["direction"], "worsened")
        self.assertEqual(diff["risk_score"]["delta"], 30)

        back = compare_reports(after, before)
        self.assertEqual([f["id"] for f in back["findings"]["resolved"]],
                         ["new-risk"])
        self.assertEqual(back["direction"], "improved")

    def test_changed_finding_fields(self):
        before = report([finding("conc", 10, verification_status="unknown",
                                 verification_detail="")])
        after = report([finding("conc", 25,
                                verification_status="contradicted",
                                verification_detail="RPC vs RugCheck")])
        diff = compare_reports(before, after)
        self.assertEqual(len(diff["findings"]["changed"]), 1)
        changes = diff["findings"]["changed"][0]["changes"]
        self.assertEqual(changes["points"], [10, 25])
        self.assertEqual(changes["severity"], ["medium", "high"])
        self.assertEqual(changes["verification.status"],
                         ["unknown", "contradicted"])
        self.assertEqual(diff["findings"]["unchanged"], 0)

    def test_auto_reject_resolved_but_points_rise_is_mixed(self):
        before = report([finding("mint-authority", 0, auto_reject=True,
                                 category="contract")])
        after = report([finding("conc", 50)])
        diff = compare_reports(before, after)
        self.assertEqual(diff["verdict"],
                         {"before": "RED", "after": "YELLOW",
                          "changed": True})
        self.assertEqual(diff["auto_reject"]["resolved"],
                         ["mint-authority"])
        self.assertEqual(diff["direction"], "mixed")

    def test_auto_reject_added(self):
        before = report([])
        after = report([finding("freeze-authority", 0, auto_reject=True,
                                category="contract")])
        diff = compare_reports(before, after)
        self.assertEqual(diff["auto_reject"]["added"], ["freeze-authority"])
        self.assertEqual(diff["direction"], "worsened")

    def test_metrics_delta_only_when_both_numeric(self):
        before = report([], mcap=1000, total_holders=50, vol24=None)
        after = report([], mcap=1500, total_holders=40, vol24=99)
        diff = compare_reports(before, after)
        self.assertEqual(diff["metrics"]["mcap"]["delta"], 500)
        self.assertEqual(diff["metrics"]["total_holders"]["delta"], -10)
        self.assertNotIn("vol24", diff["metrics"])

    def test_mint_mismatch_rejected(self):
        before, after = report([]), report([])
        after["mint"] = "OtherMint22222222222222222222222222222222"
        with self.assertRaisesRegex(ValueError, "mint mismatch"):
            compare_reports(before, after)

    def test_reversed_screened_at_rejected(self):
        before = report([], screened_at="2026-12-21T02:00:00+00:00")
        after = report([], screened_at="2026-12-20T02:00:00+00:00")
        with self.assertRaisesRegex(ValueError, "older than before"):
            compare_reports(before, after)

    def test_screened_at_z_suffix_and_naive_rejected(self):
        ok = report([], screened_at="2026-12-21T02:00:00Z")
        validate_report(ok)
        naive = report([], screened_at="2026-12-21T02:00:00")
        with self.assertRaisesRegex(ValueError, "timezone"):
            validate_report(naive)

    def test_drift_rejected(self):
        base = report([finding("a", 10)])
        for mutate in (
                lambda r: r.update(risk_score=99),
                lambda r: r["findings_summary"].update(total=7),
                lambda r: r.update(flags=["hand-edited"]),
                lambda r: r.update(auto_reject=["ghost"]),
        ):
            drifted = copy.deepcopy(base)
            mutate(drifted)
            with self.assertRaisesRegex(ValueError, "drift"):
                validate_report(drifted)

    def test_score_cap_100_accepted(self):
        rep = report([finding("a", 80), finding("b", 50)])
        self.assertEqual(rep["risk_score"], 100)
        validate_report(rep)

    def test_malformed_reports_rejected(self):
        cases = [
            "not-a-dict",
            {"verdict": "GREEN", "risk_score": 0, "findings": []},
            report([], verdict="BLUE"),
            {**report([]), "risk_score": True},
            {**report([]), "risk_score": 101},
            {k: v for k, v in report([]).items() if k != "findings"},
            {**report([]), "findings": [{"id": "broken"}]},
        ]
        for case in cases:
            with self.assertRaises(ValueError):
                validate_report(case)

    def test_json_render_round_trip(self):
        diff = compare_reports(report([]), report([finding("a", 10)]))
        parsed = json.loads(format_compare_json(diff))
        self.assertEqual(parsed["findings"]["added"][0]["id"], "a")
        self.assertEqual(parsed["direction"], "worsened")


class CompareCliTests(unittest.TestCase):
    def _write(self, directory, name, payload):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(payload if isinstance(payload, str)
                         else json.dumps(payload))
        return path

    def test_cli_compare_text_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = self._write(tmp, "before.json", report([]))
            after = self._write(tmp, "after.json",
                                report([finding("a", 10)]))
            self.assertEqual(main(["--compare", before, after]), 0)
            self.assertEqual(main(["--compare", before, after,
                                   "--compare-format", "json"]), 0)
            loaded = load_report(after, "after")
            self.assertEqual(loaded["risk_score"], 10)

    def test_cli_compare_bad_file_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = self._write(tmp, "before.json", report([]))
            broken = self._write(tmp, "broken.json", "{not json")
            self.assertEqual(main(["--compare", before, broken]), 1)
            self.assertEqual(
                main(["--compare", before, os.path.join(tmp, "nope.json")]),
                1)

    def test_cli_usage_errors_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            main([])
        self.assertEqual(ctx.exception.code, 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "r.json", report([]))
            with self.assertRaises(SystemExit) as ctx:
                main([MINT, "--compare", path, path])
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
