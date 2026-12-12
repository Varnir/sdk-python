"""L1 wallets and their on-chain balances."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from ._api import json_body
from .amounts import from_raw_amount
from .errors import VarnirError, VarnirErrorCode, classify_rejection_message
from .networks import chain_config, chain_from_ledger_code
from .transactions import stamp_expiry
from .transport import gateway_get, gateway_post
from .config import contract_ref

__all__ = [
    "VarnirWallet",
    "VarnirWalletL1Balance",
    "WalletsMixin",
    "normalise_token_address",
]


@dataclass(frozen=True)
class VarnirWallet:
    """An L1 wallet assigned to an identity."""

    id: str
    address: str
    chain: str
    symbol: str
    key_method: str


@dataclass(frozen=True)
class VarnirWalletL1Balance:
    """A wallet's balance as the CHAIN reports it, not as the ledger does."""

    wallet: VarnirWallet
    raw: Optional[str]
    amount: Optional[str]


def normalise_token_address(address: str) -> str:
    """An L1 contract address as the registry and the L2 partition key store it.

    Lowercase, no ``0x`` or Tron ``41`` prefix. Mirrors minigate's own
    normalisation - if the two ever disagreed, every deposit of that token would
    miss its registry entry in silence.
    """
    normalised = address.strip().lower()
    if normalised.startswith("0x"):
        return normalised[2:]
    if normalised.startswith("41") and len(normalised) == 42:
        return normalised[2:]
    return normalised


class WalletsMixin:
    """Claiming, reading and sweeping L1 wallets."""

    def list_wallets(self) -> List[VarnirWallet]:
        """Every L1 wallet assigned to this identity."""
        rows = gateway_get(self.config.gateways, f"/users/{quote(self.identity)}/wallets")
        if not isinstance(rows, list):
            return []

        wallets: List[VarnirWallet] = []
        for row in rows:
            network, wallet_id, address = (
                row.get("network"),
                row.get("id"),
                row.get("address"),
            )
            if not (network and wallet_id and address):
                continue

            # An unknown chain is skipped rather than guessed: a wallet this
            # build does not understand cannot be addressed safely.
            alias = chain_from_ledger_code(network)
            if alias is None:
                try:
                    alias = chain_config(network).alias
                except (KeyError, ValueError):
                    continue

            wallets.append(
                VarnirWallet(
                    id=wallet_id,
                    address=address,
                    chain=alias,
                    symbol=chain_config(alias).native_symbol,
                    key_method=row.get("key_method") or "standard",
                )
            )
        return wallets

    def get_wallet(self, chain: str, *, key_method: str = "standard") -> VarnirWallet:
        """This identity's wallet on a chain, claiming one if it has none.

        The usual entry point: calling it repeatedly is safe and cheap.
        """
        alias = chain_config(chain).alias
        existing = next((w for w in self.list_wallets() if w.chain == alias), None)
        return existing or self.create_wallet(chain, key_method=key_method)

    def create_wallet(self, chain: str, *, key_method: str = "standard") -> VarnirWallet:
        """Claim a pregenerated L1 wallet and assign it to this identity on-chain.

        The gateway only hands out which wallet is currently free; it never
        signs the assignment. Ownership is established by a
        ``Varnir.AssignOwner`` transaction signed with this identity's own key,
        so nothing server-side decides who owns what. AssignOwner's own vote
        rejects an already-owned wallet, which makes a race against another
        caller claiming the same id surface as an error to retry rather than
        needing any reservation layer.
        """
        return self._claim_and_assign([(chain, key_method)])[0]

    #: How many times :meth:`_claim_and_assign` tries in all when the ledger
    #: refuses with "Key already assigned".
    _claim_and_assign_attempts = 3

    def _claim_and_assign(self, specs: List[Tuple[str, str]]) -> List[VarnirWallet]:
        """Claim one pool wallet per ``(chain, key_method)`` spec and assign
        them all to this identity in ONE AssignOwner transaction.

        The contract assigns every ``$o`` stream, so several wallets cost one
        ledger round and lock this identity once rather than once per wallet.

        Read-after-write tolerates lag: a gateway marks a pool wallet assigned
        only when the AssignOwner event reaches it, so a claim can pick one
        another caller just took. The contract refuses the whole transaction
        ("Key already assigned"); nothing is assigned twice. The gateway leases
        a wallet it hands out, so claiming again gets a different one: that
        refusal is retried with fresh claims for every wallet. Returns the
        wallets in spec order.
        """
        configs = [chain_config(chain) for chain, _ in specs]
        attempt = 0
        while True:
            attempt += 1
            claims = [
                self._claim_from_any_gateway(config, key_method)
                for config, (_, key_method) in zip(configs, specs)
            ]
            # One wallet keeps the original `wallet` label; more get wallet2, wallet3...
            outputs = {
                ("wallet" if i == 0 else f"wallet{i + 1}"): {"$stream": claim["id"]}
                for i, claim in enumerate(claims)
            }
            tx = {
                "$contract": contract_ref(self.config.contracts["assignOwner"]),
                "$namespace": self.config.namespace,
                # The owner is an INPUT, not an output - AssignOwner's vote reads
                # $i.owner, so the owner's own signature is what authorises this.
                "$i": {"owner": {"$stream": self.identity, "personal": True}},
                "$o": outputs,
            }
            # Time-bound and make the tx unique BEFORE signing; the signature
            # is keyed by the STREAM ID being signed for (sig_key), not by the
            # $i object key - keying it 'owner' fails with "Input Signature Incorrect".
            stamp_expiry(tx)
            try:
                self._submit(tx, sig_key=self.identity)
            except Exception as exc:
                if attempt < self._claim_and_assign_attempts and re.search(
                    r"key already assigned", str(exc), re.IGNORECASE
                ):
                    continue
                raise

            return [
                VarnirWallet(
                    id=claim["id"],
                    address=claim["address"],
                    chain=config.alias,
                    symbol=config.native_symbol,
                    key_method=claim.get("key_method") or key_method,
                )
                for claim, config, (_, key_method) in zip(claims, configs, specs)
            ]

    def _claim_from_any_gateway(self, config, key_method: str) -> Dict[str, Any]:
        """Claim a wallet, trying EVERY gateway rather than only the first.

        :func:`gateway_get` fails over on transport errors alone, which is right
        for a read every gateway answers identically. A pool claim is not one of
        those: each gateway serves from its own watchlist, those watchlists
        drift apart in practice, and a gateway with nothing left replies 200
        with an error body - so the usual failover never triggers and the claim
        fails with wallets sitting on the gateway next door. Seen locally with
        one gateway on zero while three others held four each.

        "No wallet here" is a node-local answer rather than a network-wide
        truth, which is what makes trying the next one correct instead of merely
        hopeful - unlike a ledger rejection, where every node agrees and moving
        on is just asking a second time for the same no.
        """
        path = (
            f"/pregen-pool/claim/{quote(config.alias)}"
            f"/{quote(config.pool_symbol)}/{quote(key_method)}"
            # ?identity= lets the gateway refuse an account already past its wallet cap.
            f"?identity={quote(self.identity, safe='')}"
        )

        last_error: Optional[str] = None
        for gateway in self.config.gateways:
            try:
                claim = gateway_get([gateway], path)
            except VarnirError as exc:
                last_error = str(exc)
                continue

            if not isinstance(claim, dict):
                last_error = f"{gateway} answered with something unexpected."
                continue
            if claim.get("code") == "plan_limit":
                # The account's refusal, not this gateway's: every gateway would say the same.
                raise VarnirError(VarnirErrorCode.PLAN_LIMIT, claim.get("error") or "plan limit reached")
            if claim.get("error"):
                last_error = claim["error"]
                continue
            if claim.get("id") and claim.get("address"):
                return claim
            last_error = f"{gateway} returned no wallet for {config.alias}."

        raise VarnirError(
            VarnirErrorCode.NOT_FOUND,
            f"no {config.alias} wallet could be claimed from any of the "
            f"{len(self.config.gateways)} gateways. Last answer: {last_error or 'none'}",
        )

    def get_wallet_l1_balances(self, chain: str) -> List[VarnirWalletL1Balance]:
        """This identity's wallet balances as the CHAIN reports them.

        L1, not L2: a live read against the chain rather than the ledger's own
        book-keeping. The two disagree whenever a deposit has landed on chain
        but not yet been credited, which is exactly when a caller is most likely
        to be looking.
        """
        config = chain_config(chain)
        wallets = [w for w in self.list_wallets() if w.chain == config.alias]
        if not wallets:
            return []

        response = gateway_post(
            self.config.gateways,
            "/l1-native-balance",
            {"network": config.alias, "addresses": [w.address for w in wallets]},
        )
        if not isinstance(response, dict) or response.get("status") != "ok":
            message = (response or {}).get("error") or "reading L1 wallet balances failed."
            raise VarnirError(classify_rejection_message(message), message)

        balances = response.get("balances") or {}
        return [
            VarnirWalletL1Balance(
                wallet=wallet,
                raw=balances.get(wallet.address),
                amount=(
                    from_raw_amount(balances[wallet.address], config.native_decimals)
                    if balances.get(wallet.address) is not None
                    else None
                ),
            )
            for wallet in wallets
        ]
