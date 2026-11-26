"""Tests for scoring rules — pure functions, fixtures only, no network."""

import unittest

from solana_token_screen.scoring import analyze

MINT = "So11111111111111111111111111111111111111112"
NULL = "11111111111111111111111111111111"

CLEAN_MINT = {
    "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "mint_authority": None, "freeze_authority": None,
    "supply": 1_000_000_000_000_000, "decimals": 6, "extensions": [],
}
CLEAN_RC = {"top10_pct": 12.0, "largest_pct": 8.0,
            "creator_rugged": False, "risks": []}
CLEAN_RC_RAW = {
    "tokenMeta": {"name": "Clean Coin", "updateAuthority": NULL,
                  "mutable": False},
    "transferFee": {}, "topHolders": [{"pct": 8.0}, {"pct": 1.0}],
    "creator": "DevWallet11111111111111111111111111111111",
    "creatorBalance": 0, "creatorTokens": 1,
    "insiderNetworks": [], "graphInsidersDetected": 0,
    "risks": [], "score_normalised": 5, "totalHolders": 1200,
    "lockers": {}, "rugged": False,
}
CLEAN_PAIR = {
    "symbol": "CLEAN", "dex": "pumpfun", "mcap": 10_000, "vol24": 5_000,
    "liq": 0, "txns_h1": {"buys": 40, "sells": 25},
    "txns_h24": {"buys": 400, "sells": 300},
    "chg_h1": 12.0, "chg_m5": 1.0, "pair": {},
}


def base(**over):
    kw = {"mint": MINT, "mint_info": dict(CLEAN_MINT),
          "rugcheck": dict(CLEAN_RC), "rugcheck_raw": dict(CLEAN_RC_RAW),
          "pair_stats": dict(CLEAN_PAIR), "holders_pct": 4.0}
    kw.update(over)
    return analyze(**kw)


class TestVerdicts(unittest.TestCase):
    def test_clean_pumpfun_token_is_green(self):
        r = base()
        self.assertEqual(r["verdict"], "GREEN")
        self.assertLessEqual(r["risk_score"], 40)
        self.assertEqual(r["auto_reject"], [])

    def test_freeze_authority_is_auto_red(self):
        mint = dict(CLEAN_MINT, freeze_authority="Freeze11111111111111111111111111111111")
        r = base(mint_info=mint)
        self.assertEqual(r["verdict"], "RED")
        self.assertTrue(any("freeze authority still active" in f
                            for f in r["auto_reject"]))

    def test_mint_authority_is_auto_red(self):
        mint = dict(CLEAN_MINT, mint_authority="Mint111111111111111111111111111111111")
        r = base(mint_info=mint)
        self.assertEqual(r["verdict"], "RED")

    def test_dangerous_extension_is_auto_red(self):
        mint = dict(CLEAN_MINT,
                    owner="TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                    extensions=["metadataPointer", "transferFeeConfig"])
        r = base(mint_info=mint)
        self.assertEqual(r["verdict"], "RED")
        self.assertTrue(any("transferFeeConfig" in f for f in r["auto_reject"]))

    def test_token2022_metadata_only_is_not_rejected(self):
        mint = dict(CLEAN_MINT,
                    owner="TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                    extensions=["metadataPointer", "tokenMetadata"])
        r = base(mint_info=mint)
        self.assertEqual(r["verdict"], "GREEN")

    def test_transfer_fee_is_auto_red(self):
        raw = dict(CLEAN_RC_RAW, transferFee={"pct": 5})
        r = base(rugcheck_raw=raw)
        self.assertEqual(r["verdict"], "RED")

    def test_creator_rugged_history_is_auto_red(self):
        rc = dict(CLEAN_RC, creator_rugged=True)
        r = base(rugcheck=rc)
        self.assertEqual(r["verdict"], "RED")

    def test_concentrated_holders_over_35_is_auto_red(self):
        r = base(holders_pct=41.0)
        self.assertEqual(r["verdict"], "RED")

    def test_unreadable_mint_is_red_with_unknown_core(self):
        r = base(mint_info=None)
        self.assertEqual(r["verdict"], "RED")
        self.assertTrue(r["unknown_core"])
        self.assertEqual(r["mint_authority"], "UNKNOWN")

    def test_amm_token_without_locker_data_caps_at_yellow(self):
        # Verified RugCheck gap (24 Nov 2026): no locker data for PumpSwap
        # pairs, so LP status is UNKNOWN and verdict can be at most YELLOW.
        pair = dict(CLEAN_PAIR, dex="pumpswap", liq=50_000)
        r = base(pair_stats=pair)
        self.assertEqual(r["verdict"], "YELLOW")
        self.assertTrue(r["unknown_secondary"])

    def test_amm_token_with_locked_lp_can_be_green(self):
        pair = dict(CLEAN_PAIR, dex="pumpswap", liq=50_000)
        raw = dict(CLEAN_RC_RAW, lockers={"locker1": {"usd": 50000}})
        r = base(pair_stats=pair, rugcheck_raw=raw)
        self.assertEqual(r["verdict"], "GREEN")

    def test_insider_network_adds_20_and_flags(self):
        raw = dict(CLEAN_RC_RAW, insiderNetworks=[{"n": 1}, {"n": 2}],
                   graphInsidersDetected=33)
        r = base(rugcheck_raw=raw)
        self.assertGreaterEqual(r["risk_score"], 20)
        self.assertTrue(any("insider network" in f for f in r["flags"]))

    def test_no_sells_with_buys_is_suspect(self):
        pair = dict(CLEAN_PAIR,
                    txns_h1={"buys": 30, "sells": 0},
                    txns_h24={"buys": 300, "sells": 100})
        r = base(pair_stats=pair)
        self.assertGreaterEqual(r["risk_score"], 20)
        self.assertIn("no sells in last hour", r["honeypot"])

    def test_update_authority_adds_15(self):
        raw = dict(CLEAN_RC_RAW)
        raw["tokenMeta"] = dict(raw["tokenMeta"],
                                updateAuthority="Upd111111111111111111111111111111111")
        r = base(rugcheck_raw=raw)
        self.assertGreaterEqual(r["risk_score"], 15)

    def test_score_capped_at_100(self):
        mint = dict(CLEAN_MINT, freeze_authority="F1111111111111111111111111111111111",
                    mint_authority="M1111111111111111111111111111111111")
        raw = dict(CLEAN_RC_RAW, insiderNetworks=[{"n": 1}] * 5,
                   graphInsidersDetected=100,
                   risks=[{"level": "danger", "name": "x"}] * 5)
        raw["tokenMeta"] = dict(raw["tokenMeta"],
                                updateAuthority="U1111111111111111111111111111111111")
        pair = dict(CLEAN_PAIR, txns_h1={"buys": 50, "sells": 0},
                    chg_h1=300.0, liq=100)
        # 20 insider + 20 danger + 20 no-sells + 15 momentum + 15 update
        # authority + 15 concentrated holders = 105 -> capped at 100.
        r = base(mint_info=mint, rugcheck_raw=raw, pair_stats=pair,
                 holders_pct=30.0)
        self.assertEqual(r["risk_score"], 100)
        self.assertEqual(r["verdict"], "RED")

    def test_rugcheck_down_still_scores_with_unknown(self):
        r = base(rugcheck=None, rugcheck_raw=None)
        self.assertEqual(r["verdict"], "YELLOW")
        self.assertTrue(r["unknown_secondary"])

    def test_total_holders_zero_is_treated_as_unknown(self):
        raw = dict(CLEAN_RC_RAW, totalHolders=0)
        r = base(rugcheck_raw=raw)
        self.assertIsNone(r["total_holders"])
        self.assertFalse(any("only 0 holders" in f for f in r["flags"]))


if __name__ == "__main__":
    unittest.main()
