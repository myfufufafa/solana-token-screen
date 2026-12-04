# solana-token-screen

Read-only security screen for Solana tokens. No API key, no wallet, no
transactions — it only reads public data and tells you whether a token is
worth further analysis.

It checks, per token mint:

| Area | What is checked |
| --- | --- |
| **Contract** | mint authority, freeze authority, update authority, token program (SPL vs Token-2022), dangerous Token-2022 extensions (`transferHook`, `permanentDelegate`, `transferFeeConfig`, `nonTransferable`, `defaultAccountState`), hidden transfer fee |
| **Rug pull** | holder concentration (top-10 excluding the largest holder, normally the bonding curve / pool), dev wallet balance and history, insider networks, creator rugged-token history |
| **Honeypot / sellability** | observed on-chain sells in the last hour / 24h — **no test buy is ever made** |
| **Liquidity** | total liquidity, bonding-curve progress vs AMM, LP-lock status, volume, momentum |

Output: a **risk score 0–100** (lower = safer) and a verdict:

- **GREEN** (0–40) — worth further analysis. Not a safety guarantee, not a buy signal.
- **YELLOW** (41–60, or any secondary data missing) — risk unclear, do not buy yet.
- **RED** (≥61, any auto-reject flag, or core data unreadable) — reject.

Auto-reject: active mint/freeze authority, dangerous extension, transfer
fee, creator with rugged-token history, top-10 ex-largest concentration
> 35%.

## Honest limits

- Data that cannot be read is reported **UNKNOWN**, never guessed.
- RugCheck returns **no locker data for PumpSwap pairs** (verified 24 Nov
  2026, even for healthy graduated tokens), so LP-lock status for AMM
  tokens is UNKNOWN and the verdict is capped at YELLOW.
- Historical liquidity changes, wash trading, pre-launch distribution
  and dev sell patterns cannot be judged from free APIs — reported UNKNOWN.
- Sellability is a proxy (observed sells), not a simulated trade.
- A low RugCheck score alone is **not** enough: a token with RugCheck
  score 1 was found with 33 insider accounts in 3 networks — the insider
  graph is checked separately.
- Regulated stablecoins (e.g. USDC) screen **RED by design**: their
  mint/freeze authorities are active on purpose. This tool is built for
  new/memecoin screening, not for judging stablecoins.

## Install

```bash
pip install solana-token-screen
# or from source (Python 3.9+, no Python dependencies — stdlib only, with a
# curl fallback for endpoints that reject stdlib HTTP clients)
git clone https://github.com/myfufufafa/solana-token-screen
cd solana-token-screen
pip install -e .
```

## Usage

```bash
solana-token-screen <MINT>
solana-token-screen <MINT> --json
solana-token-screen <MINT> --rpc-url https://api.mainnet-beta.solana.com
```

Example (USDC mint, for demo purposes only — a stablecoin is not a
screening target):

```bash
solana-token-screen EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
```

See [`examples/sample-report.md`](examples/sample-report.md) for a full
sample report.

## Data sources

- Solana JSON-RPC (`getAccountInfo`, `getTokenLargestAccounts`) — public endpoint, no key.
- [RugCheck](https://rugcheck.xyz) free API — creator, insiders, risks, lockers.
- [Dexscreener](https://dexscreener.com) free API — pair, price, volume, buy/sell counts.

## Tests

```bash
python -m unittest discover -s tests -v
```

All tests use fixtures — no network access.

## Security notes

All fetching goes through `src/solana_token_screen/fetch.py`, hardened
against server-side request forgery (SSRF) following the patterns of
`elementalsouls/Claude-BugHunter` (MIT), skill `hunt-ssrf` (15 public
reports: cloud-metadata SSRF, DNS rebinding, redirect-chain bypass):

- **Host allowlist** — the fixed APIs are only fetched from
  `api.mainnet-beta.solana.com`, `api.rugcheck.xyz`,
  `api.dexscreener.com`. A custom `--rpc-url` host is allowed only as
  an explicit operator choice, never from token data.
- **HTTPS only, no credentials in URLs.**
- **No encoded-IP tricks** — decimal (`2130706433`), hex
  (`0x7f000001`), octal (`0177.0.0.1`) and short-form (`127.1`) hosts
  are rejected before any DNS lookup.
- **Resolved IPs must be public** — loopback, RFC1918, link-local
  (`169.254.0.0/16`, the cloud metadata range), multicast and
  documentation ranges fail closed; DNS failure fails closed too.
  Exception: 198.18.0.0/15 (RFC 6598 benchmarking range), which some
  egress proxies use to represent public hosts.
- **Redirects are never followed** — a 3xx response is a failed fetch
  on both the urllib and the curl path.

Honest limitation: the DNS check happens *before* the fetch, and the
fetch re-resolves the hostname, so a hostile DNS server could answer
differently the second time (DNS rebinding / TOCTOU). Fully closing
that needs IP pinning in a custom opener — out of scope for a
read-only CLI; the rules above still block every static bypass.

## Changelog

- **0.2.0 (4 Dec 2026)** — SSRF-hardened fetching (see Security notes):
  new `fetch.py` (host allowlist, HTTPS-only, public-IP check,
  no redirects); `--rpc-url` still supported but must be HTTPS and
  resolve to a public IP. 47 unit tests (20 new), all offline.
- **0.1.0 (26 Nov 2026)** — initial release: mint/freeze authority,
  Token-2022 extensions, holder concentration, insider networks,
  liquidity, sellability proxy, 0–100 risk score + GREEN/YELLOW/RED.

## Methodology notes

- Three independent sources (RPC + RugCheck + Dexscreener) are
  cross-checked; a single source never decides the verdict alone.
- Scoring rules and calibration are documented in
  [`src/solana_token_screen/scoring.py`](src/solana_token_screen/scoring.py)
  and were validated against live screens in Nov 2026 (see the screening
  spec in the repo history of the author's trading bot).
- Inspired by the audit discipline of Cloudflare's
  [`security-audit-skill`](https://github.com/cloudflare/security-audit-skill)
  (MIT): every finding needs a concrete boundary and result; anything
  that cannot be verified is `UNKNOWN` / needs-validation, never assumed.

## Disclaimer

This tool is a screening aid, not financial advice and not a security
audit. A GREEN verdict does not mean a token is safe. Always do your own
research; never invest more than you can afford to lose.

## License

MIT — see [LICENSE](LICENSE).
