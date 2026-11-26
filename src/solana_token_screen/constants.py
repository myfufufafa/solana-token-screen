"""Constants: program IDs, dangerous extensions, scoring thresholds."""

NULL_ADDRESS = "11111111111111111111111111111111"

TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

# Token-2022 extensions that are rug / honeypot vectors.
DANGEROUS_EXTENSIONS = frozenset({
    "transferHook",
    "permanentDelegate",
    "transferFeeConfig",
    "nonTransferable",
    "defaultAccountState",
})

# pump.fun tokens graduate from the bonding curve around this market cap.
GRAD_MCAP_USD = 69_000.0

# Risk-score bands (lower = safer). 0-40 GREEN, 41-60 YELLOW, >=61 RED.
# Any auto-reject flag or missing core data forces RED regardless of score.
BAND_GREEN_MAX = 40
BAND_YELLOW_MAX = 60

# Holder-concentration thresholds (% of supply held by top-10 excluding
# the largest holder, which is normally the bonding curve or AMM pool).
TOP10_REJECT_PCT = 35.0
TOP10_HIGH_PCT = 25.0
TOP10_MED_PCT = 15.0

DEFAULT_RPC_URL = "https://api.mainnet-beta.solana.com"
RUGCHECK_URL = "https://api.rugcheck.xyz/v1/tokens/{mint}/report"
DEXSCREENER_TOKENS_URL = "https://api.dexscreener.com/latest/dex/tokens/{mint}"
