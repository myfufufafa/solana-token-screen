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
solana-token-screen <MINT> --fail-on high   # exit 3 if any finding >= high
solana-token-screen <MINT> --json > screen-1.json
solana-token-screen --compare screen-1.json screen-2.json   # what changed?
solana-token-screen --batch mints.txt            # screen a watchlist
solana-token-screen --batch mints.txt --batch-format json --fail-on high
solana-token-screen --history screens/   # trend across saved reports
```

## Findings (machine-readable, two-stage verification)

Every flag, auto-reject and UNKNOWN is also a structured finding in the
JSON report (`findings` + `findings_summary`), so pipelines never parse
human sentences:

```json
{"id": "transfer-fee", "severity": "critical", "category": "contract",
 "title": "transfer fee 5% (hidden tax)", "points": 0, "auto_reject": true,
 "evidence": {"source": "rugcheck", "observed": 5},
 "verification": {"status": "confirmed",
                  "detail": "on-chain transferFeeConfig extension present"}}
```

Verification is two-stage, following the audit discipline of Cloudflare's
[`security-audit-skill`](https://github.com/cloudflare/security-audit-skill)
(MIT; pattern rewritten here, no code adopted): stage 1 detects on one
source, stage 2 corroborates against an independent source where one
exists — transfer fee vs the on-chain `transferFeeConfig` extension,
holder concentration RPC vs RugCheck. Status is `confirmed`,
`contradicted` (sources disagree — surfaced with both figures, points
kept, never averaged away), `single-source`, or `unknown` (data
unreadable; core unknowns are critical severity). Finding points always
sum to the scored contribution (RugCheck danger/warn caps are allocated
across findings), counts in `findings_summary` are recomputed from the
list, and the schema is validated fail-closed
(`solana_token_screen.findings.validate_findings`). The human
`auto_reject` / `flags` / UNKNOWN lists are derived from the findings,
so text and JSON cannot drift. `--fail-on SEVERITY` turns this into a CI
gate (exit 3). See [`examples/findings-sample.json`](examples/findings-sample.json)
(fictional fixture output: 2 confirmed, 1 contradicted, 1 single-source).
```

## Re-screen compare (what changed since last screen?)

Save `--json` reports (each now carries a `screened_at` UTC timestamp)
and diff two screens of the same mint, fully offline:

```bash
solana-token-screen --compare before.json after.json
solana-token-screen --compare before.json after.json --compare-format json
```

The diff reports verdict + risk-score movement, findings added /
resolved / changed (severity, points, verification status, evidence),
auto-rejects added or resolved, and deltas for numeric metrics both
screens recorded (mcap, holders, concentration, …). Direction is
`improved` / `worsened` / `unchanged` / `mixed` — an auto-reject
resolving while points rise is reported as `mixed`, never rounded to
"improved". Provenance is fail-closed, following the receipt/audit
discipline of [`HiveForensics-AI/knolo-core`](https://github.com/HiveForensics-AI/knolo-core)
(Apache-2.0; pattern rewritten here, no code adopted — integrity
verification proves a record is untampered, not that its claims are
true): different mints are rejected, an "after" report older than the
"before" report is rejected, and any report whose stored score,
summary or legacy lists disagree with its findings list is rejected as
drift instead of producing a confident-looking diff. Reports from
before 0.3.0 (no findings) cannot be compared — re-screen with
`--json`. See [`examples/compare-sample.txt`](examples/compare-sample.txt)
(fictional fixture: score 8 → 35, direction `worsened`).

## Batch screening (watchlist)

Screen a whole watchlist in one run — one mint per line, `#` comments
allowed, at most 50 unique mints:

```bash
solana-token-screen --batch mints.txt [--workers 2] [--batch-format json]
```

Following the data-gateway discipline of
[`HKUDS/Vibe-Trading`](https://github.com/HKUDS/Vibe-Trading) (MIT;
pattern rewritten here, no code adopted — bounded concurrency and
explicit coverage/freshness instead of silently partial data):

- **Preflight first.** The whole list is validated (base58 mint shape)
  before the first fetch; one bad line rejects the batch naming its
  line number, instead of failing at mint 40 after 39 screens.
- **Bounded concurrency.** `--workers` is 1–4 (default 2). The three
  upstream APIs are free and rate-limited; unbounded fan-out would
  429 them, and a 429 degrades a source to UNKNOWN — worse verdicts,
  not just a slower run.
- **Coverage is stated.** Duplicates are screened once and the skipped
  count is reported; a mint whose screen fails is an explicit `ERROR`
  entry in its input position (results always keep input order), and
  the summary counts screened / GREEN / YELLOW / RED / errors /
  auto-reject mints separately. Exit code: 3 if `--fail-on` trips on
  any mint, else 1 if any mint errored (partial coverage), else 0.

See [`examples/mints-sample.txt`](examples/mints-sample.txt) and
[`examples/batch-sample.txt`](examples/batch-sample.txt) (fictional
fixture output).

## Screen history (persistent vs flapping findings)

`--compare` diffs two screens; a watchlist re-screened weekly produces
a directory of them. Point `--history` at that directory (offline,
grouped by mint, worst current verdict first):

```bash
solana-token-screen --history screens/ [--history-format json]
```

Per mint it reports the verdict/score trajectory (worst verdict kept
visible even when the latest screen is clean), auto-rejects
ever/current/resolved — a clean latest screen never erases an
auto-reject that appeared before — and every finding classified by
persistence across the whole window: `persistent` (every screen),
`flapping` (appeared/disappeared at least twice — usually a data
source intermittently unreadable, not a risk resolving; named even
when the latest streak looks calm), `resolved`, `new`, or `emerging`,
with present count, latest streak and transition count. Metrics show
first -> last recorded value with how often they were recorded at all.

The persistent-findings framing follows
[`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon)
(Apache-2.0; pattern rewritten here, no code adopted, nothing
offensive run): findings kept across the whole engagement window,
not dying in a one-shot report.

Fail-closed: every `*.json` file in the directory must be a valid
report — one corrupt file aborts the history naming the file, because
silently skipping it would fabricate persistence streaks. Every report
needs `screened_at` (0.4.0+) to be ordered, and duplicate timestamps
for one mint are rejected as ambiguous. See
[`examples/history-sample.txt`](examples/history-sample.txt)
(fictional fixture: concentration persistent but falling, insider
networks flapping).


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

- **0.6.0 (31 Dec 2026)** — screen history (see above): new
  `history.py` (directory of saved reports grouped by mint, verdict /
  score trajectory with worst verdict retained, auto-reject
  ever/current/resolved, findings classified persistent / flapping /
  resolved / new / emerging with streaks + transitions, metric
  first->last with recording count; corrupt file aborts naming it,
  missing/duplicate `screened_at` rejected), `--history` CLI
  (text/JSON), fictional history example. Also bumps the duplicated
  version string in `fetch.py` (User-Agent) to match. Scores and
  verdicts unchanged. 116 unit tests (16 new), all offline.

- **0.5.0 (26 Dec 2026)** — batch screening (see above): new
  `batch.py` (whole-list preflight with line numbers, duplicate
  accounting, bounded concurrency 1–4 workers, per-mint error
  isolation, input-order results, coverage summary), `--batch` CLI
  (text/JSON, `--fail-on` gate across mints, exit 1 on partial
  coverage), fictional batch examples. Also fixes the stale
  `User-Agent` (still said 0.2.0). Scores and verdicts unchanged.
  100 unit tests (16 new), all offline.
- **0.4.0 (21 Dec 2026)** — re-screen compare (see above): new
  `compare.py` (fail-closed report validation incl. drift detection,
  same-mint + timestamp-order checks, findings added/resolved/changed,
  honest `mixed` direction, metric deltas), `--compare` CLI (offline,
  text/JSON), `screened_at` timestamp in JSON reports, fictional
  before/after examples. Scores and verdicts unchanged. 84 unit tests
  (16 new), all offline.
- **0.3.0 (15 Dec 2026)** — structured findings with two-stage
  verification (see Findings above): new `findings.py` (canonical
  schema, fail-closed validation, severity bands, recomputed summary,
  threshold gate), scorer refactored so every rule emits a finding and
  the legacy lists are derived from them, `--fail-on` CLI gate
  (exit 3), findings section in the text report. Scores and verdicts
  unchanged from 0.2.0; points that used to be added silently
  (moderate concentration, thin liquidity, few holders) are now
  visible findings. 68 unit tests (21 new), all offline.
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
