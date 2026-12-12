"""Where a network lives, and which contracts it runs.

Ported from the ``NETWORKS`` table in
the TypeScript SDK's ``src/networks.ts``.

Contract ids are per-network addresses, not names: the same contract deployed
to a different network has a different id, and a contract deployed under a NEW
name gets a fresh stream rather than updating in place. So these are data, not
constants to be guessed, and they belong beside the endpoints that serve them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence
from .networks import chains_for_environment

__all__ = ["NetworkConfig", "NETWORKS", "network_config", "contract_ref"]


@dataclass(frozen=True)
class NetworkConfig:
    """One Varnir deployment: where to reach it and what runs on it."""

    name: str
    label: str
    #: Consensus nodes. A transaction goes to these.
    ledger_nodes: Sequence[str]
    #: Read gateways. Balances and stream reads come from these.
    gateways: Sequence[str]
    #: The scanner's REST API - invoices, webhooks, ledger-key reads.
    api_base_url: str
    namespace: str
    contracts: Dict[str, str]
    #: The token registry's own stream. Public state the contract maintains,
    #: not a contract itself - readers need the id, so it lives here.
    token_registry_stream: str
    chains: List[str] = field(default_factory=list)


NETWORKS: Dict[str, NetworkConfig] = {
    "testnet": NetworkConfig(
        name="testnet",
        label="Varnir testnet",
        ledger_nodes=[f"https://node{n}-testnet.varnir.site" for n in (1, 2, 3, 4)],
        gateways=[f"https://gate{n}-testnet.varnir.site" for n in (1, 2, 3, 4)],
        api_base_url="https://scanner.varnir.site",
        namespace="varnir",
        contracts={
            "onboard": "79bfad7705d57b81e4e15cbce425686d97e240972e5d319058c675685bc4dc98",
            "assignOwner": "fd9e832e1169d5fb1aa7a591cdbd8bb74dff7addde4e26176bf21f6569ef8e64",
            "cryptoTransfer": "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f",
            "keys": "b6270b7200a7deefdd568a2cb174f5658af5756b021adc67a6dd7e958e8994c1",
            "tokenRegistry": "1f0778d8c2c8e58d9ebb08d6adcb59bd5bfe2f8a18e712d7ae46aabeccd075ed",
            "swap": "0a1bfa700f4d0798442c985c6b677a2819e3c67250fda438bca377c4fb7dff29",
            # Social recovery (Varnir.Recovery), deployed 2026-09-23.
            "recovery": "23e033bbba208de4a7ce51f27a23ee299909847ff0f5f4f4eb5445c379f2ce79",
            # Varnir.Plans and its config stream: a wallet check signs its
            # credit hold against these.
            "plans": "76f193e869e21934868647c20411a7bf168eda74da82e4635e677e479ec35420",
            "plansConfig": "838429b38548b2847e0cc8e2f574c7cff0ef3af065e9289dc928851384dc08ab",
            # Varnir.Invoices (invoices on the ledger), switched on for the
            # testnet scanner 2026-11-26 (INVOICES_CONTRACT_ID).
            "invoices": "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e",
        },
        token_registry_stream=(
            "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0"
        ),
        chains=chains_for_environment("testnet"),
    ),
}


def network_config(
    network: str = "testnet",
    *,
    ledger_nodes: Optional[Sequence[str]] = None,
    gateways: Optional[Sequence[str]] = None,
    api_base_url: Optional[str] = None,
    contracts: Optional[Dict[str, str]] = None,
) -> NetworkConfig:
    """Resolve a named network, optionally pointing it somewhere else.

    The overrides exist for Varnir's local development network and private testnets. Anything
    left out falls back to the named network's own value, so overriding only
    ``ledger_nodes`` is a valid thing to do. ``contracts`` is merged over the
    network's own ids (the reference's ``endpoints.contracts``): it is how a
    network that does not carry a contract yet names it, for example
    ``contracts={"tenants": "<64 hex>"}`` for :meth:`VarnirClient.leave_tenant`.
    """
    base = NETWORKS.get(network)
    if base is None:
        known = ", ".join(sorted(NETWORKS))
        raise KeyError(f"unknown network {network!r} - known: {known}")
    if (
        ledger_nodes is None
        and gateways is None
        and api_base_url is None
        and not contracts
    ):
        return base
    return NetworkConfig(
        name=base.name,
        label=base.label,
        ledger_nodes=list(ledger_nodes) if ledger_nodes else base.ledger_nodes,
        gateways=list(gateways) if gateways else base.gateways,
        api_base_url=api_base_url or base.api_base_url,
        namespace=base.namespace,
        contracts={**base.contracts, **(contracts or {})},
        token_registry_stream=base.token_registry_stream,
        chains=list(base.chains),
    )


def contract_ref(contract_id: str) -> str:
    """A contract id as a transaction should reference it.

    Deploying an edited contract UPDATES it in place at the same stream id
    and adds the new source under a new version, rather than replacing the
    old entry. A transaction naming a BARE id can then go on resolving to a
    stale, already-loaded version indefinitely - reproduced live during a
    testnet deploy, and the reason minigate's own ``Chain.getContract`` does
    exactly this. ``@1`` matches any 1.x.x-x, so it always picks up the
    current source without a node restart.

    This port sent bare ids on every transaction it ever built. Nothing
    caught it: the shared ``core.json`` shapes are generated by handing the
    builders a placeholder contract string, so the wrapping is applied
    somewhere those vectors never look. The recorded REQUEST vectors show
    ``$contract`` carrying ``@1`` on every write, which is what finally
    surfaced it.

    Ids stay bare where they are stored, and bare in an order's ``domain``
    (which is a signed replay guard naming the deployment, not a reference
    the ledger resolves). The wildcard belongs on the reference only.
    """
    return contract_id if "@" in contract_id else f"{contract_id}@1"
