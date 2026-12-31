"""Tests for screen history (0.6.0). Fixtures only, no network."""

import copy
import json
import os
import tempfile
import unittest

from solana_token_screen.cli import main
from solana_token_screen.findings import make_finding, summarize
from solana_token_screen.history import (
    build_history,
    format_history_json,
    format_history_text,
    load_history_dir,
)

MINT = "ExampleMint1111111111111111111111111111111"
OTHER = "OtherMint222222222222222222222222222222222"


def finding(fid, points=10, **kw):
    kw.setdefault("source", "rugcheck")
    kw.setdefault("observed", points)
    return make_finding(fid, kw.pop("category", "holders"),
                        kw.pop("title", f"{fid} title"),
                        points=points, **kw)


def report(findings, day, mint=MINT, **extra):
    points = sum(f["points"] for f in findings)
    rep = {
        "mint": mint,
        "verdict": "RED" if any(f["auto_reject"] for f in findings)
                   or points >= 61 else "YELLOW" if points >= 41
                   else "GREEN",
        "risk_score": min(100, points),
        "findings": findings,
        "findings_summary": summarize(findings),
        "auto_reject": [f["title"] for f in findings if f["auto_reject"]],
        "flags": [f["title"] for f in findings
                  if not f["auto_reject"] and f["category"] != "data"],
        "unknown_core": [],
        "unknown_secondary": [],
        "screened_at": f"2026-12-{day:02d}T00:00:00+00:00",
    }
    rep.update(extra)
    return rep


def by_id(mint_hist):
    return {r["id"]: r for r in mint_hist["findings"]}


class HistoryTests(unittest.TestCase):
    def test_persistent_flapping_resolved_new(self):
        reps = [
            report([finding("always", 5), finding("flap", 5),
                    finding("gone", 5)], 1),
            report([finding("always", 5), finding("gone", 5)], 8),
            report([finding("always", 5), finding("flap", 5)], 15),
            report([finding("always", 5), finding("flap", 5),
                    finding("fresh", 5)], 22),
        ]
        hist = build_history(reps)["mints"][0]
        recs = by_id(hist)
        self.assertEqual(recs["always"]["kind"], "persistent")
        self.assertEqual(recs["always"]["present"], 4)
        self.assertEqual(recs["always"]["latest_streak"], 4)
        self.assertEqual(recs["flap"]["kind"], "flapping")
        self.assertEqual(recs["flap"]["transitions"], 2)
        self.assertEqual(recs["gone"]["kind"], "resolved")
        self.assertFalse(recs["gone"]["present_in_latest"])
        self.assertEqual(recs["fresh"]["kind"], "new")
        self.assertEqual(hist["screens"], 4)
        self.assertEqual(hist["scores"], [15, 10, 10, 15])

    def test_flapping_beats_calm_latest_streak(self):
        # present, absent, present, present: latest streak 2 looks calm,
        # but the earlier disappearance is exactly what must be named.
        reps = [report([finding("x", 5)], 1), report([], 2),
                report([finding("x", 5)], 3), report([finding("x", 5)], 4)]
        rec = by_id(build_history(reps)["mints"][0])["x"]
        self.assertEqual(rec["kind"], "flapping")
        self.assertEqual(rec["latest_streak"], 2)

    def test_auto_reject_ever_survives_clean_latest(self):
        reps = [
            report([finding("mint-authority", 0, auto_reject=True,
                            category="contract")], 1),
            report([], 8),
        ]
        hist = build_history(reps)["mints"][0]
        self.assertEqual(hist["current_verdict"], "GREEN")
        self.assertEqual(hist["worst_verdict"], "RED")
        self.assertEqual(hist["auto_reject"]["ever"], ["mint-authority"])
        self.assertEqual(hist["auto_reject"]["current"], [])
        self.assertEqual(hist["auto_reject"]["resolved"],
                         ["mint-authority"])
        self.assertIn("AUTO-REJECT ever: mint-authority",
                      format_history_text(build_history(reps)))

    def test_ordering_by_timestamp_not_input_order(self):
        reps = [report([finding("a", 30)], 15),
                report([finding("a", 5)], 1),
                report([finding("a", 10)], 8)]
        hist = build_history(reps)["mints"][0]
        self.assertEqual(hist["scores"], [5, 10, 30])
        self.assertEqual(hist["score_delta"], 25)
        self.assertEqual(hist["direction"], "worsened")

    def test_missing_screened_at_rejected(self):
        rep = report([], 1)
        del rep["screened_at"]
        with self.assertRaisesRegex(ValueError, "no screened_at"):
            build_history([rep, report([], 2)])

    def test_duplicate_timestamp_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate screened_at"):
            build_history([report([], 1), report([], 1)])

    def test_single_screen_group_labelled(self):
        hist = build_history([report([finding("a", 5)], 1)])["mints"][0]
        self.assertEqual(hist["direction"], "single-screen")
        self.assertEqual(by_id(hist)["a"]["kind"], "persistent")

    def test_multiple_mints_worst_current_first(self):
        reps = [report([], 1), report([], 2),
                report([finding("bad", 70)], 1, mint=OTHER),
                report([finding("bad", 70)], 2, mint=OTHER)]
        hist = build_history(reps)
        self.assertEqual([m["mint"] for m in hist["mints"]],
                         [OTHER, MINT])
        self.assertEqual(hist["summary"], {"mints": 2, "reports": 4})

    def test_metrics_first_last_recorded(self):
        reps = [report([], 1, total_holders=100),
                report([], 2),  # metric unreadable that screen
                report([], 3, total_holders=250)]
        metrics = build_history(reps)["mints"][0]["metrics"]
        self.assertEqual(metrics["total_holders"],
                         {"first": 100, "last": 250, "delta": 150,
                          "recorded": 2})

    def test_input_not_mutated(self):
        reps = [report([finding("a", 5)], 2), report([], 1)]
        snapshot = copy.deepcopy(reps)
        build_history(reps)
        self.assertEqual(reps, snapshot)

    def test_empty_rejected(self):
        with self.assertRaisesRegex(ValueError, "no reports"):
            build_history([])

    def test_render_json_roundtrip(self):
        reps = [report([finding("a", 5)], 1), report([], 2)]
        parsed = json.loads(format_history_json(build_history(reps)))
        self.assertEqual(parsed["summary"]["reports"], 2)


class HistoryCliTests(unittest.TestCase):
    def _write_dir(self, reps, extra=None):
        tmp = tempfile.mkdtemp()
        for i, rep in enumerate(reps):
            with open(os.path.join(tmp, f"screen-{i}.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(rep, fh)
        if extra:
            with open(os.path.join(tmp, "notes.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(extra)
        return tmp

    def test_cli_history_text_and_json(self):
        tmp = self._write_dir([report([finding("a", 5)], 1),
                               report([], 2)], extra="not a report")
        self.assertEqual(main(["--history", tmp]), 0)
        self.assertEqual(main(["--history", tmp,
                               "--history-format", "json"]), 0)

    def test_corrupt_file_aborts_naming_it(self):
        tmp = self._write_dir([report([], 1)])
        with open(os.path.join(tmp, "broken.json"), "w",
                  encoding="utf-8") as fh:
            fh.write("{not json")
        with self.assertRaisesRegex(ValueError, "broken.json"):
            load_history_dir(tmp)
        self.assertEqual(main(["--history", tmp]), 1)

    def test_empty_and_missing_dir(self):
        tmp = tempfile.mkdtemp()
        self.assertEqual(main(["--history", tmp]), 1)
        self.assertEqual(main(["--history", tmp + "/nope"]), 1)

    def test_history_exclusive_with_mint_and_fail_on(self):
        tmp = self._write_dir([report([], 1)])
        with self.assertRaises(SystemExit):
            main([MINT, "--history", tmp])
        with self.assertRaises(SystemExit):
            main(["--history", tmp, "--fail-on", "high"])


if __name__ == "__main__":
    unittest.main()
