"""Chain identity: aliases, ledger codes, decimals.

Ported from the TypeScript SDK's ``src/networks.ts`` and
the network-codes package's ``index.ts``. See
https://docs.varnir.site/sdk/core-contract section 5.

A chain is nameable three ways and they are NOT interchangeable:

* the **alias** a caller passes (``'sep'``, ``'niles'``, ``'tbnb'``)
* the **ledger code** the ledger stores (``'SEP'``, ``'TRX-NILE'``, ``'tBNB'``)
* the **registry key** the on-ledger token registry uses (upper-case)

Getting this wrong does not raise; it silently addresses a different asset, so
every conversion goes through this module rather than an ad-hoc ``.upper()``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

__all__ = [
    "VarnirChain",
    "ChainConfig",
    "CHAINS",
    "chain_config",
    "chain_from_ledger_code",
    "chains_for_environment",
    "network_family",
    "registry_entry",
    "to_ledger_code",
    "to_registry_network_key",
]


class VarnirChain:
    """The aliases a caller passes. Values match the TypeScript enum exactly."""

    SEPOLIA = "sep"
    TRON_NILE = "niles"
    BNB_TESTNET = "tbnb"
    BASE_SEPOLIA = "base-sepolia"
    POLYGON_AMOY = "polygon-amoy"
    ARB_SEPOLIA = "arb-sepolia"


@dataclass(frozen=True)
class ChainConfig:
    """One chain's identity and money-shape facts."""

    alias: str
    label: str
    ledger_code: str
    pool_symbol: str
    native_symbol: str
    native_decimals: int
    #: Raw smallest units held back from a native send to cover L1 gas.
    native_send_gas_reserve: str


def _load_registry() -> list:
    """The network registry this package embeds (``networks.json``, copied from
    ``@varnir/network-codes`` by ``tests/vectors/generate.ts``)."""
    return json.loads(Path(__file__).with_name("networks.json").read_text(encoding="utf-8"))["networks"]


def _chains_from_registry(networks: list) -> Dict[str, ChainConfig]:
    """The SDK's chains: every ENABLED TESTNET registry entry with a pregen
    pool, keyed by alias - the same rule as generate.ts (the reference's
    testnet chain list). Keeps the
    registry's order (sorted by alias)."""
    out: Dict[str, ChainConfig] = {}
    for n in networks:
        if not n.get("enabled") or not n.get("pool") or n.get("environment") != "testnet":
            continue
        out[n["canonical"]] = ChainConfig(
            alias=n["canonical"],
            label=n["label"],
            ledger_code=n["ledger"],
            pool_symbol=n["pool"]["symbol"],
            native_symbol=n["nativeSymbol"],
            native_decimals=int(n["nativeDecimals"]),
            native_send_gas_reserve=n["nativeGasReserve"],
        )
    return out


_REGISTRY = _load_registry()

#: Read from the embedded network registry, not written out by hand: Sepolia
#: (0.0001 ETH reserve), Tron Nile (1.1 TRX) and BNB Smart Chain testnet
#: (0.0005 BNB), Base Sepolia (0.00072 ETH) and Polygon Amoy (0.024 POL) today. A new chain needs only a regenerated networks.json.
CHAINS: Dict[str, ChainConfig] = _chains_from_registry(_REGISTRY)


def chains_for_environment(environment: str) -> List[str]:
    """The aliases of the chains in one environment (``'testnet'``), in
    registry order - what a named network's ``chains`` lists."""
    envs = {n["canonical"]: n["environment"] for n in _REGISTRY}
    return [alias for alias in CHAINS if envs.get(alias) == environment]

# Every spelling that resolves to a chain: alias and ledger code, lower-cased.
_INDEX: Dict[str, ChainConfig] = {}
for _cfg in CHAINS.values():
    _INDEX[_cfg.alias.lower()] = _cfg
    _INDEX[_cfg.ledger_code.lower()] = _cfg


def registry_entry(network: str) -> Optional[dict]:
    """The registry entry for ANY network, enabled or not, by canonical code,
    ledger code or alias (case-insensitive); ``None`` when not carried."""
    wanted = network.strip().lower()
    for n in _REGISTRY:
        names = [n["canonical"], n["ledger"], *n.get("aliases", [])]
        if wanted in (x.lower() for x in names):
            return n
    return None


def network_family(network: str) -> Optional[str]:
    """The family of ANY registry network, enabled or not: ``'evm'``, ``'tron'``,
    ``'solana'`` or ``'bitcoin'`` (``None`` for a code the registry does not
    carry). Reads the whole registry, unlike :data:`CHAINS`, so a disabled
    network such as ``'btc-testnet4'`` still answers."""
    entry = registry_entry(network)
    return entry["family"] if entry else None


def chain_config(network: str) -> ChainConfig:
    """Resolve a chain by alias (``'sep'``) or ledger code (``'SEP'``).

    Raises ``KeyError`` rather than guessing: an unknown chain that resolved to
    a default would address the wrong asset silently.
    """
    cfg = _INDEX.get(network.strip().lower())
    if cfg is None:
        known = ", ".join(sorted({c.alias for c in CHAINS.values()}))
        raise KeyError(f"unknown chain {network!r} - known aliases: {known}")
    return cfg


def chain_from_ledger_code(ledger_code: str) -> Optional[str]:
    """Reverse of ``chain_config(...).ledger_code``: ``'TRX-NILE'`` -> ``'niles'``."""
    wanted = ledger_code.strip().lower()
    cfg = _INDEX.get(wanted)
    return cfg.alias if cfg is not None else None


def to_ledger_code(network: str) -> str:
    """The ledger's own spelling for a chain.

    Returns the code EXACTLY as ``CHAINS`` declares it, including the mixed-case
    ``'tBNB'``. An unrecognised value comes back trimmed and upper-cased, which
    matches the convention the ad-hoc folds used before this was centralised.

    .. warning::
       ``'tBNB'`` here vs. ``'TBNB'`` in the on-ledger registry is a real,
       acknowledged inconsistency (core-contract section 10.2), not a bug in
       this function. A call site that must preserve ``'TBNB'`` wants
       :func:`to_registry_network_key`, not this. Blindly switching one for the
       other addresses a different asset.
    """
    cfg = _INDEX.get(network.strip().lower())
    return cfg.ledger_code if cfg is not None else network.strip().upper()


def to_registry_network_key(network: str) -> str:
    """The upper-case key the on-ledger token registry is keyed by.

    This is where ``'tBNB'`` becomes ``'TBNB'``. Deliberately a separate
    function from :func:`to_ledger_code` so the difference is a choice at the
    call site rather than a casing accident.
    """
    return to_ledger_code(network).upper()
