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

__version__ = "0.6.0"

from .batch import parse_mint_list, run_batch
from .compare import compare_reports, validate_report
from .history import build_history, load_history_dir
from .findings import meets_threshold, summarize, validate_findings
from .report import format_text
from .scoring import analyze

__all__ = ["__version__", "analyze", "compare_reports", "format_text",
           "meets_threshold", "parse_mint_list", "run_batch", "summarize",
           "validate_findings", "validate_report", "build_history",
           "load_history_dir"]
