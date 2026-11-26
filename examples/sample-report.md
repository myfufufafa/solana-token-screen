# Sample report

Output of `solana-token-screen <MINT>` for a healthy pump.fun-style token
(fixture data — see `tests/test_scoring.py::test_clean_pumpfun_token_is_green`).

```text
SOLANA TOKEN SECURITY SCREEN — 2026-11-26 09:00 WIB
Sources: Solana RPC + Dexscreener + RugCheck (free, no key).
GREEN = worth further analysis, NOT a safety guarantee and NOT a buy signal.

[GREEN] TOKEN: CLEAN (Clean Coin) | RISK SCORE: 0/100
CONTRACT ADDRESS: So11111111111111111111111111111111111111112
NETWORK: Solana
MINT AUTHORITY: REVOKED | FREEZE AUTHORITY: REVOKED | UPDATE AUTHORITY: REVOKED/null (mutable: False)
TOKEN PROGRAM: SPL Token | EXTENSIONS: none | TRANSFER FEE: UNKNOWN
TOP 10 HOLDERS: top-10 total 12.0%, largest 8.0%, top-10 ex-largest 4.0%, total holders 1200
DEV WALLET: DevWallet11111111111111111111111111111111 | dev balance: 0 | tokens created by dev: 1 | insiders: 0 networks / 0 accounts
LIQUIDITY: bonding curve (no LP), progress ~14% | mcap $10,000 | vol24 $5,000
LIQUIDITY STATUS: curve is program-controlled (dev cannot pull); migrates on graduation | LP: N/A (bonding curve)
BUY/SELL TEST: NOT tested via transaction (no position, no test buy). Proxy: 25 sells observed 1h / 300 sells 24h.
HONEYPOT INDICATOR: no indicator
RUG PULL INDICATOR: no indicator
RISK SCORE: 0/100 (RugCheck score: 5)
FINAL STATUS: GREEN
```

An AMM token with the same clean contract but no verifiable LP lock would
come back **YELLOW** (`UNKNOWN (secondary): LP-lock status unverifiable`),
and a token with an active freeze authority would come back **RED**.
