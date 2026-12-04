"""Read-only data sources: Solana JSON-RPC, RugCheck, Dexscreener.

All three are free public APIs and need no API key. Every fetch returns
``None`` on failure instead of raising, so a missing source degrades to
UNKNOWN in the report rather than crashing the screen. All fetching goes
through ``fetch.get_json``, which enforces the SSRF rules (host
allowlist, HTTPS only, public IPs only, no redirects).
"""

from __future__ import annotations

from .constants import (
    DEFAULT_RPC_URL,
    DEXSCREENER_TOKENS_URL,
    RUGCHECK_URL,
    TOKEN_2022_PROGRAM,
    TOKEN_PROGRAM,
)
from .fetch import get_json, host_of

TIMEOUT = 20


# ---------------------------------------------------------------- RPC

def rpc_post(rpc_url: str, method: str, params: list) -> dict | None:
    """One Solana JSON-RPC call. Returns the ``result`` object or None.

    The RPC host is operator-supplied (``--rpc-url``), so it is passed
    as ``extra_host`` — still HTTPS-only and still required to resolve
    to a public IP (see ``fetch.validate_fetch_url``).
    """
    payload = get_json(rpc_url, method="POST",
                       body={"jsonrpc": "2.0", "id": 1,
                             "method": method, "params": params},
                       extra_host=host_of(rpc_url))
    if not payload or payload.get("error"):
        return None
    return payload.get("result")


def fetch_mint_info(mint: str, rpc_url: str = DEFAULT_RPC_URL) -> dict | None:
    """Parsed mint account. None when the account does not exist / unreadable."""
    res = rpc_post(rpc_url, "getAccountInfo",
                   [mint, {"encoding": "jsonParsed"}])
    if not res:
        return None
    value = res.get("value")
    if not value:
        return None
    data = value.get("data") or {}
    parsed = data.get("parsed") or {} if isinstance(data, dict) else {}
    info = parsed.get("info") or {} if isinstance(parsed, dict) else {}
    return {
        "owner": value.get("owner"),
        "mint_authority": info.get("mintAuthority"),
        "freeze_authority": info.get("freezeAuthority"),
        "supply": int(info.get("supply") or 0),
        "decimals": info.get("decimals"),
        "extensions": [e.get("extension")
                       for e in (info.get("extensions") or [])],
    }


def fetch_top_holders(mint: str,
                      rpc_url: str = DEFAULT_RPC_URL) -> list[tuple[str, float]] | None:
    """Top-20 holders as (address, uiAmount). None on failure (often 429)."""
    res = rpc_post(rpc_url, "getTokenLargestAccounts", [mint])
    if not res:
        return None
    out = []
    for entry in res.get("value") or []:
        amount = entry.get("amount") or {}
        out.append((entry.get("address"),
                    float(amount.get("uiAmount") or 0)))
    return out


def top_holders_pct(holders: list[tuple[str, float]] | None,
                    supply_ui: float) -> float | None:
    """% of supply held by top-10 EXCLUDING the largest holder.

    The largest holder of a pump.fun coin is almost always the bonding
    curve (or the AMM pool after graduation) — that is normal, not a rug
    signal. What is measured is the next 9 largest holders. None when the
    data is unavailable, so the caller can mark it UNKNOWN.
    """
    if not holders or not supply_ui or supply_ui <= 0:
        return None
    amounts = sorted((amt for _, amt in holders), reverse=True)
    return sum(amounts[1:10]) / supply_ui * 100


def program_name(owner: str | None) -> str:
    if owner == TOKEN_2022_PROGRAM:
        return "Token-2022"
    if owner == TOKEN_PROGRAM:
        return "SPL Token"
    return "UNKNOWN"


# ------------------------------------------------------------ RugCheck

CREATOR_RUGGED_RISK = "Creator history of rugged tokens"


def parse_rugcheck_report(raw: dict | None) -> dict | None:
    """Extract the signals we score from a raw RugCheck report (pure)."""
    if not isinstance(raw, dict) or raw.get("error"):
        return None
    top_holders = raw.get("topHolders") or []
    risks = [r.get("name") for r in raw.get("risks") or []]
    return {
        # Empty topHolders means "no data", not "0% held by top-10".
        "top10_pct": (sum(h.get("pct", 0) for h in top_holders[:10])
                      if top_holders else None),
        "largest_pct": top_holders[0].get("pct", 0) if top_holders else None,
        "creator_rugged": CREATOR_RUGGED_RISK in risks,
        "risks": risks,
    }


def fetch_rugcheck(mint: str) -> tuple[dict | None, dict | None]:
    """(parsed summary, raw report). Either element is None on failure."""
    raw = get_json(RUGCHECK_URL.format(mint=mint))
    if raw is None:
        return None, None
    return parse_rugcheck_report(raw), raw


# ---------------------------------------------------------- Dexscreener

def pick_pair(pairs: list, mint: str) -> dict | None:
    """Best-liquidity pair where the mint is the BASE token.

    Dexscreener's token endpoint also returns pairs where the mint is only
    the quote token (e.g. PUMP/USDC for the USDC mint) — those have the
    wrong symbol/dex. Prefer base-token pairs; fall back to any pair.
    """
    if not pairs:
        return None
    base_pairs = [p for p in pairs
                  if ((p.get("baseToken") or {}).get("address") == mint)]
    pool = base_pairs or pairs
    pool.sort(key=lambda p: (p.get("liquidity") or {}).get("usd") or 0,
              reverse=True)
    return pool[0]


def fetch_pair_stats(mint: str) -> dict | None:
    """Best-liquidity pair for a mint: symbol, dex, mcap, volume, txns.

    Returns None when Dexscreener has no pair (e.g. token never traded).
    """
    data = get_json(DEXSCREENER_TOKENS_URL.format(mint=mint))
    if not data:
        return None
    pair = pick_pair(data.get("pairs") or [], mint)
    if not pair:
        return None
    txns = pair.get("txns") or {}
    price_change = pair.get("priceChange") or {}
    return {
        "symbol": (pair.get("baseToken") or {}).get("symbol"),
        "dex": pair.get("dexId"),
        "mcap": pair.get("marketCap"),
        "liq": (pair.get("liquidity") or {}).get("usd") or 0,
        "vol24": (pair.get("volume") or {}).get("h24") or 0,
        "age_h": None,  # pair age is not exposed by this endpoint
        "txns_h1": txns.get("h1") or {},
        "txns_h24": txns.get("h24") or {},
        "chg_h1": price_change.get("h1"),
        "chg_m5": price_change.get("m5"),
        "pair": pair,
    }
