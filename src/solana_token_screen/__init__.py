"""Solana token security screening — read-only, no keys, no transactions.

Checks a Solana token mint against on-chain data (Solana RPC), RugCheck
and Dexscreener, then produces a risk score (0-100, lower is safer) and a
GREEN / YELLOW / RED verdict.

Design rules (from the screening spec):
- Never fabricate a check result. Data that cannot be read is UNKNOWN,
  never filled in with a guess.
- No test buys. Sellability is judged from observed on-chain sells only.
- A GREEN verdict means "worth further analysis", never "safe" and never
  a buy signal.
"""

__version__ = "0.3.0"

from .findings import meets_threshold, summarize, validate_findings
from .report import format_text
from .scoring import analyze

__all__ = ["__version__", "analyze", "format_text", "meets_threshold",
           "summarize", "validate_findings"]
