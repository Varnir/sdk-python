"""The deposit minimum for EVM and Tron, and the invoice check built on it.

Ported from the network-codes package's ``deposit-minimum.ts`` (owner ruling
2026-11-10, testnet figures 2026-11-23): l1-relay and minigate drop a deposit
below its asset's minimum, so it is never credited. An invoice is paid by ONE
deposit of the exact amount, so an invoice below the minimum could never be
paid: :func:`ledger_invoice_minimum_problem` refuses it before anything is
signed (the ledger's ``create`` does not check it).

Only the published defaults: a gateway override (``DEPOSIT_MINIMUMS``) is
server config this client cannot see. Bitcoin, Solana, a network the registry
does not carry and a token with no known value have no minimum.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .networks import registry_entry

__all__ = [
    "NATIVE_DEPOSIT_MINIMUMS",
    "TESTNET_NATIVE_DEPOSIT_MINIMUMS",
    "DEPOSIT_MINIMUM_STABLECOINS",
    "STABLECOIN_DEPOSIT_MINIMUM",
    "deposit_minimum",
    "ledger_invoice_minimum_problem",
]

#: Rough US$1 of each native coin, in whole units, by the registry's ``nativeSymbol``.
NATIVE_DEPOSIT_MINIMUMS: Dict[str, str] = {
    "ETH": "0.0003",  # ETH at about US$3,300
    "BNB": "0.0015",  # BNB at about US$650
    "TRX": "3",  # TRX at about US$0.33
    "POL": "4",  # POL at about US$0.25
}

#: Testnet native minimums, in whole units, by the registry's CANONICAL code (never by symbol:
#: Sepolia ETH and mainnet ETH share one). Used only for a network the registry marks 'testnet'.
TESTNET_NATIVE_DEPOSIT_MINIMUMS: Dict[str, str] = {
    "sep": "0.00001",
    "base-sepolia": "0.00001",
    "arb-sepolia": "0.00001",
    "tbnb": "0.0001",
    "niles": "0.1",
    "shasta": "0.1",
    "polygon-amoy": "0.01",
}

#: Dollar stablecoins, by upper-case registry symbol (VUSDC is Varnir's own testnet USDC stand-in).
DEPOSIT_MINIMUM_STABLECOINS = ("USDT", "TETHER", "USDC", "VUSDC")
#: A stablecoin's minimum, in whole units (at the token's own decimals).
STABLECOIN_DEPOSIT_MINIMUM = "1"

_WHOLE = re.compile(r"\d+(\.\d+)?")


def _whole_to_raw(whole: str, decimals: int) -> Optional[int]:
    """A whole-unit decimal string as raw smallest units, exactly; ``None`` when malformed or finer than ``decimals``."""
    if not _WHOLE.fullmatch(whole) or isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:
        return None
    integer, _, frac = whole.partition(".")
    if len(frac) > decimals:
        return None
    return int(integer + frac.ljust(decimals, "0"))


def deposit_minimum(
    network: str, contract: Optional[str], symbol: Optional[str] = None, decimals: Optional[int] = None
) -> Optional[Dict[str, Any]]:
    """The default minimum for one asset, ``{"raw": int, "whole": str}``, or ``None`` when not gated.

    ``contract`` is ``None`` for the native coin. A token is gated only when its
    registry symbol (any case) is a dollar stablecoin: one whole unit at its own
    ``decimals``. Natives: the testnet row for a network the registry marks
    ``testnet`` that the testnet table names, else the production figure by symbol.
    """
    facts = registry_entry(network)
    if facts is None or facts.get("family") not in ("evm", "tron"):
        return None
    if contract is None:
        dec: Optional[int] = facts.get("nativeDecimals")
        whole = (
            TESTNET_NATIVE_DEPOSIT_MINIMUMS.get(facts.get("canonical"))
            if facts.get("environment") == "testnet"
            else None
        )
        if whole is None:
            whole = NATIVE_DEPOSIT_MINIMUMS.get(str(facts.get("nativeSymbol", "")).upper())
    else:
        dec = decimals if isinstance(decimals, int) and not isinstance(decimals, bool) else None
        whole = (
            STABLECOIN_DEPOSIT_MINIMUM
            if (symbol or "").strip().upper() in DEPOSIT_MINIMUM_STABLECOINS
            else None
        )
    raw = _whole_to_raw(whole, dec) if whole is not None and dec is not None else None
    if whole is None or raw is None:
        return None
    return {"raw": raw, "whole": whole}


def ledger_invoice_minimum_problem(
    ledger_code: str, label: str, token_key: str, symbol: str, decimals: int, amount_raw: str
) -> Optional[str]:
    """Why an invoice of ``amount_raw`` cannot be paid on this chain (the deposit minimum), or ``None``.

    ``symbol`` is the registry's for a token, the chain's native symbol for
    ``#native``. The message ends "Nothing was signed.": ``create_invoice`` checks
    this before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
    """
    native = token_key == "#native"
    m = deposit_minimum(ledger_code, None if native else token_key, symbol, decimals)
    if m is None or int(amount_raw) >= m["raw"]:
        return None
    return (
        f"The minimum payment on {label} is {m['whole']} {symbol}. Smaller deposits are not registered, "
        "so this invoice could never be paid. Nothing was signed."
    )
