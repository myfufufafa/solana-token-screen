"""Tests for structured findings + two-stage verification (0.3.0).

Fixtures only, no network. Reuses the clean-token fixtures from
test_scoring by importing them.
"""

import unittest

from solana_token_screen.findings import (
    make_finding,
    meets_threshold,
    severity_for,
    summarize,
    validate_finding,
    validate_findings,
)
from solana_token_screen.report import format_json, format_text
from solana_token_screen.scoring import analyze

from test_scoring import CLEAN_MINT, CLEAN_PAIR, CLEAN_RC, CLEAN_RC_RAW, MINT, NULL


def base(**over):
    kw = {"mint": MINT, "mint_info": dict(CLEAN_MINT),
          "rugcheck": dict(CLEAN_RC), "rugcheck_raw": dict(CLEAN_RC_RAW),
          "pair_stats": dict(CLEAN_PAIR), "holders_pct": 4.0}
    kw.update(over)
    return analyze(**kw)


def by_id(report):
    return {f["id"]: f for f in report["findings"]}


class TestFindingSchema(unittest.TestCase):
    def test_severity_bands(self):
        self.assertEqual(severity_for(0, True), "critical")
        self.assertEqual(severity_for(20, False), "high")
        self.assertEqual(severity_for(15, False), "high")
        self.assertEqual(severity_for(10, False), "medium")
        self.assertEqual(severity_for(8, False), "medium")
        self.assertEqual(severity_for(5, False), "low")
        self.assertEqual(severity_for(0, False), "info")

    def test_make_finding_canonical_shape(self):
        f = make_finding("x", "contract", "title", points=15,
                         source="rugcheck", observed=1)
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["verification"]["status"], "single-source")
        validate_finding(f)

    def test_severity_may_escalate_never_downgrade(self):
        f = make_finding("x", "data", "unreadable", source="none",
                         observed=None, verification_status="unknown",
                         severity="critical")
        self.assertEqual(f["severity"], "critical")
        with self.assertRaises(ValueError):
            make_finding("x", "contract", "t", points=20, source="s",
                         observed=1, severity="low")

    def test_validate_rejects_drift(self):
        good = make_finding("x", "contract", "t", source="s", observed=1)
        for mutate in (
                lambda f: f.update(extra=1),
                lambda f: f.pop("evidence"),
                lambda f: f.update(severity="severe"),
                lambda f: f.update(category="vibes"),
                lambda f: f.update(points=-1),
                lambda f: f.update(points=True),
                lambda f: f["verification"].update(status="probably"),
                lambda f: f["evidence"].update(source=""),
        ):
            bad = {**good, "evidence": dict(good["evidence"]),
                   "verification": dict(good["verification"])}
            mutate(bad)
            with self.assertRaises(ValueError):
                validate_finding(bad)

    def test_duplicate_ids_rejected(self):
        f = make_finding("x", "contract", "t", source="s", observed=1)
        with self.assertRaises(ValueError):
            validate_findings([f, dict(f)])

    def test_summarize_recomputed_from_list(self):
        findings = [
            make_finding("a", "contract", "t", auto_reject=True,
                         source="s", observed=1),
            make_finding("b", "market", "t", points=8, source="s",
                         observed=1, verification_status="confirmed"),
        ]
        s = summarize(findings)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["by_severity"]["critical"], 1)
        self.assertEqual(s["by_severity"]["medium"], 1)
        self.assertEqual(s["by_verification"]["confirmed"], 1)
        self.assertEqual(s["auto_reject"], 1)
        self.assertEqual(s["points"], 8)

    def test_meets_threshold(self):
        findings = [make_finding("a", "market", "t", points=8,
                                 source="s", observed=1)]
        self.assertTrue(meets_threshold(findings, "medium"))
        self.assertTrue(meets_threshold(findings, "low"))
        self.assertFalse(meets_threshold(findings, "high"))
        self.assertFalse(meets_threshold([], "info"))
        with self.assertRaises(ValueError):
            meets_threshold(findings, "severe")


class TestFindingsInReport(unittest.TestCase):
    def test_clean_token_has_no_findings(self):
        r = base()
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["findings_summary"]["total"], 0)
        self.assertEqual(r["verdict"], "GREEN")

    def test_legacy_lists_derived_from_findings(self):
        mint = dict(CLEAN_MINT, freeze_authority="Freeze11111111111111111111111111111111")
        raw = dict(CLEAN_RC_RAW, insiderNetworks=[{"n": 1}],
                   graphInsidersDetected=9)
        r = base(mint_info=mint, rugcheck_raw=raw)
        self.assertEqual(r["auto_reject"],
                         [f["title"] for f in r["findings"]
                          if f["auto_reject"]])
        self.assertIn("freeze authority still active (honeypot?)",
                      r["auto_reject"])
        self.assertTrue(any("insider network" in t for t in r["flags"]))
        validate_findings(r["findings"])

    def test_finding_points_sum_to_risk_score(self):
        # Includes capped RugCheck risks: 5 dangers + 5 warns would be
        # 65 uncapped; allocation must keep the sum honest.
        raw = dict(CLEAN_RC_RAW,
                   risks=[{"level": "danger", "name": f"d{i}"}
                          for i in range(5)]
                   + [{"level": "warn", "name": f"w{i}"}
                      for i in range(5)])
        r = base(rugcheck_raw=raw)
        self.assertEqual(sum(f["points"] for f in r["findings"]),
                         r["risk_score"])
        self.assertEqual(r["risk_score"], 29)  # 20 danger cap + 9 warn cap

    def test_silent_points_now_visible(self):
        # 0.2.0 added these points with no flag; now they are findings.
        r = base(holders_pct=20.0)  # moderate concentration: +8
        f = by_id(r)["holder-concentration-medium"]
        self.assertEqual(f["points"], 8)
        pair = dict(CLEAN_PAIR, dex="pumpswap", liq=15_000)
        raw = dict(CLEAN_RC_RAW, lockers={"l1": {}})
        r = base(pair_stats=pair, rugcheck_raw=raw)
        self.assertEqual(by_id(r)["thin-liquidity"]["points"], 10)
        raw = dict(CLEAN_RC_RAW, totalHolders=80)
        r = base(rugcheck_raw=raw)
        self.assertEqual(by_id(r)["few-holders"]["points"], 5)

    def test_unknown_core_is_critical_unknown(self):
        r = base(mint_info=None)
        f = by_id(r)["mint-info-unreadable"]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["verification"]["status"], "unknown")
        self.assertEqual(r["unknown_core"], [f["title"]])
        self.assertTrue(meets_threshold(r["findings"], "critical"))

    def test_unknown_secondary_is_medium_unknown(self):
        r = base(rugcheck=None, rugcheck_raw=None)
        f = by_id(r)["rugcheck-unreadable"]
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["verification"]["status"], "unknown")
        self.assertIn(f["title"], r["unknown_secondary"])


class TestTwoStageVerification(unittest.TestCase):
    def test_transfer_fee_confirmed_by_on_chain_extension(self):
        mint = dict(CLEAN_MINT,
                    owner="TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                    extensions=["transferFeeConfig"])
        raw = dict(CLEAN_RC_RAW, transferFee={"pct": 5})
        r = base(mint_info=mint, rugcheck_raw=raw)
        self.assertEqual(by_id(r)["transfer-fee"]
                         ["verification"]["status"], "confirmed")
        self.assertEqual(by_id(r)["dangerous-extension"]
                         ["verification"]["status"], "confirmed")

    def test_transfer_fee_single_source_without_extension(self):
        raw = dict(CLEAN_RC_RAW, transferFee={"pct": 5})
        r = base(rugcheck_raw=raw)
        f = by_id(r)["transfer-fee"]
        self.assertEqual(f["verification"]["status"], "single-source")
        self.assertIn("no transferFeeConfig", f["verification"]["detail"])

    def test_concentration_confirmed_when_sources_agree(self):
        # RPC 30.0 vs RugCheck 38.0 - 8.0 = 30.0: exact agreement.
        rc = dict(CLEAN_RC, top10_pct=38.0, largest_pct=8.0)
        r = base(rugcheck=rc, holders_pct=30.0)
        f = by_id(r)["holder-concentration-high"]
        self.assertEqual(f["verification"]["status"], "confirmed")

    def test_concentration_contradicted_keeps_points(self):
        # RPC says 30% (high, +15), RugCheck implies 4%: contradiction
        # is surfaced, points and severity are NOT quietly dropped.
        r = base(holders_pct=30.0)
        f = by_id(r)["holder-concentration-high"]
        self.assertEqual(f["verification"]["status"], "contradicted")
        self.assertEqual(f["points"], 15)
        self.assertEqual(f["severity"], "high")
        self.assertIn("not averaged", f["verification"]["detail"])

    def test_concentration_single_source_rpc_only(self):
        rc = dict(CLEAN_RC, top10_pct=None, largest_pct=None)
        r = base(rugcheck=rc, holders_pct=30.0)
        f = by_id(r)["holder-concentration-high"]
        self.assertEqual(f["verification"]["status"], "single-source")
        self.assertEqual(f["verification"]["detail"], "RPC only")


class TestReportRendering(unittest.TestCase):
    def test_text_report_lists_findings(self):
        mint = dict(CLEAN_MINT, mint_authority="Mint111111111111111111111111111111111")
        text = format_text(base(mint_info=mint))
        self.assertIn("FINDINGS (1: critical 1):", text)
        self.assertIn("[CRITICAL] mint-authority-active", text)
        self.assertIn("FINAL STATUS: RED", text)

    def test_json_report_carries_findings(self):
        import json
        r = base(holders_pct=41.0)
        parsed = json.loads(format_json(r))
        self.assertEqual(parsed["findings"][0]["id"],
                         "holder-concentration-reject")
        self.assertEqual(parsed["findings_summary"]["auto_reject"], 1)

    def test_null_update_authority_still_clean(self):
        raw = dict(CLEAN_RC_RAW)
        raw["tokenMeta"] = dict(raw["tokenMeta"], updateAuthority=NULL)
        self.assertEqual(base(rugcheck_raw=raw)["findings"], [])


if __name__ == "__main__":
    unittest.main()
