"""``VarnirClient`` - reads and the money path.

Ported from the TypeScript SDK's ``src/varnir-client.ts``.

Reads go through ``/console/stream/<id>`` on a gateway, which returns consensus
state - what every node agrees is true - so there is no key material in any of
it and a read needs no signature. A client constructed without a
``private_key`` can do those and nothing else, on purpose.

Writes serialise the transaction once, sign those exact bytes, and submit the
same string unchanged. Re-serialising between signing and sending is not
guaranteed to reproduce the same bytes, and the bytes ARE the signed message.

**The one thing to know before using :meth:`VarnirClient.send`:** over the
signing key's co-sign threshold it returns a HELD proposal rather than moving
money, and it does so without raising. Check ``result.settled``.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote

from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ._api import ApiMixin, KeyPairHex, api_key_auth_headers, json_body
from ._checks import WalletCheckMixin
from ._commerce import CommerceMixin
from ._holds import HoldsMixin
from ._keys import KeysMixin, _key_hash_hex
from ._orders import OrdersMixin
from ._recovery import RecoveryMixin
from ._wallets import WalletsMixin, normalise_token_address
from .amounts import from_raw_amount, to_raw_amount
from .config import NetworkConfig, contract_ref, network_config
from .errors import VarnirError, VarnirErrorCode
from .keys import compute_identity, same_public_key
from .address import assert_valid_l1_address
from .networks import chain_from_ledger_code, chain_config
from .signing import public_key_for_private_key, sign_payload
from .transactions import envelope, key_change_tx, onboard_tx, send_tx, transfer_on_ledger_tx
from .entry_node import send_to_stream_node
from .node_read import (
    DEFAULT_NODE_READ_QUORUM,
    read_streams_from_nodes,
    validate_quorum,
)
from .tenant_tag import (
    NAME_ITS_SHARD,
    build_member_withdrawal,
    fee_bound_shape,
    build_membership_transfer,
    identity_tenancy,
    is_switch_off_tag_refusal,
    membership_tenancy_id,
    proposal_escrow_shard,
    quote_member_fee,
    shard_index_for,
    shard_stream_id,
)
from .transport import LedgerRejection
from .tag_free_switch import read_tag_free_fees_on_from_nodes

#: How long a switch-off refusal of a self-added tenancy tag is remembered, in seconds (in memory, per client).
TAG_FREE_OFF_MEMORY_S = 300
#: What _own_tenancy_docs returns when it is untagged only because a switch-off refusal is remembered.
_TAG_FREE_OFF_REMEMBERED = object()

from .transactions import LEDGER_TX_TTL_MS
from .transport import GatewayHttpError, gateway_get, send_to_any_node
from .order_proposals import held_by_partition, held_order_hashes
from .withdrawal_hold import TransferHold, hold_from_responses, parse_transfer_hold


def _tm_key(own: Any) -> str:
    """The membership record (``tm``) a switch-off refusal is remembered for, per call."""
    return json.dumps(own.get("tm") if isinstance(own, dict) else None, sort_keys=True)


__all__ = [
    "VarnirClient",
    "VarnirBalance",
    "VarnirToken",
    "LedgerKey",
    "TransferProposal",
    "SendResult",
    "TenantTransfer",
    "TenantFeeQuote",
    "PayoutSpeed",
    "PAYOUT_SPEEDS",
    "is_identity_id",
]

#: 64 lowercase hex characters, no `0x` - a Varnir identity id, as opposed to
#: an L1 address. Matches the TypeScript reference's `isIdentityId` exactly.
_IDENTITY_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_ref(ref: Optional[str], method: str) -> None:
    """Fail fast, before any request, on a ``ref`` outside 1-256 characters.

    Matches the TypeScript reference's ``repeatFields`` validation exactly -
    same bound, same message shape.
    """
    if ref is not None and not (isinstance(ref, str) and 1 <= len(ref) <= 256):
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            f"{method}: ref must be a string of 1-256 characters",
        )


class PayoutSpeed(str):
    """How quickly an L1 withdrawal should go out - see :meth:`VarnirClient.send`.

    * ``ECONOMY``  out within 24 hours. The default when omitted.
    * ``STANDARD`` out within an hour.
    * ``INSTANT``  out straight away, on its own.
    """

    ECONOMY = "economy"
    STANDARD = "standard"
    INSTANT = "instant"


#: The payout speeds an L1 withdrawal can ask for, in the order a picker should
#: show them (slowest and cheapest first). Plain strings; see :class:`PayoutSpeed`.
PAYOUT_SPEEDS = (PayoutSpeed.ECONOMY, PayoutSpeed.STANDARD, PayoutSpeed.INSTANT)

#: What an L1 withdrawal gets when ``speed`` is omitted.
_DEFAULT_PAYOUT_SPEED = PayoutSpeed.ECONOMY

#: The route tag the scanner's ``POST /api/withdrawals/speed`` verifies
#: (the scanner's send-speed.ts's WITHDRAWAL_SPEED_ROUTE_TAG). A
#: fixed literal, like every other signed route's, never derived from a URL.
_WITHDRAWAL_SPEED_ROUTE_TAG = "POST /api/withdrawals/speed"

#: Per-attempt timeout on the speed record, so a hung API cannot hang ``send()``.
_WITHDRAWAL_SPEED_TIMEOUT = 10.0


def _validate_payout_speed(speed: Any) -> Optional[str]:
    """``speed``, checked: ``None`` stays ``None``, anything not in
    :data:`PAYOUT_SPEEDS` is refused with ``VALIDATION`` before anything is sent."""
    if speed is None:
        return None
    if isinstance(speed, str) and speed in PAYOUT_SPEEDS:
        return str(speed)
    raise VarnirError(
        VarnirErrorCode.VALIDATION,
        f"speed must be one of: {', '.join(PAYOUT_SPEEDS)} (got {speed!r}). "
        f"Nothing was sent.",
    )


def is_identity_id(value: str) -> bool:
    """Whether ``value`` is a Varnir identity id - exactly 64 lowercase hex
    characters, no ``0x`` - as opposed to an L1 address.

    :meth:`VarnirClient.send` uses this to decide whether ``to`` names an
    identity directly (settle on the ledger, no lookup needed) or might
    instead be an address of a Varnir wallet (needs a
    ``GET /wallets/by-address/...`` lookup to find out).
    """
    return bool(_IDENTITY_ID_RE.match(value))


def _is_not_found(error: BaseException) -> bool:
    """Whether ``error`` is ``gateway_get`` reporting an HTTP 404 - "not a
    Varnir address" for ``send()``'s routing lookup, as opposed to any other
    failure (a genuine outage, a timeout, a 5xx). See :class:`GatewayHttpError`.
    """
    return isinstance(error, GatewayHttpError) and error.status == 404


#: The partition key a chain's own coin lives under, as opposed to a token.
NATIVE_TOKEN_KEY = "#native"

#: Decimals for balances recorded BEFORE L2 partitions were keyed by contract
#: address, whose key is a symbol and not a resolvable address. Not a token
#: table, and it must not become one again: anything current is resolved
#: through the on-ledger registry by :meth:`VarnirClient.list_tokens`.
_LEGACY_SYMBOL_DECIMALS = {"USDT": ("USDT", 6), "TETHER": ("USDT", 6)}


def _plain_int(value: str) -> Optional[int]:
    """``value`` as an exact integer when it is a plain decimal-integer string,
    else ``None`` (so a malformed amount degrades instead of raising)."""
    return int(value) if value.isascii() and value.isdigit() else None


@dataclass(frozen=True)
class VarnirToken:
    """A token the network credits, from the on-ledger registry."""

    network: str
    address: str
    symbol: Optional[str]
    decimals: Optional[int]
    #: False for a registry entry the contract disabled (it behaves as if absent).
    enabled: bool = True


@dataclass(frozen=True)
class VarnirBalance:
    """One partition's balance.

    ``raw`` is authoritative: it is exactly what the ledger stores, in smallest
    units. ``amount`` is a convenience rendering at the token's decimals and is
    ``None`` when the decimals are unknown - which is deliberate. Guessing a
    scale would display a number that is wrong by orders of magnitude, and a
    balance is exactly the place that must not happen.
    """

    network: str
    token: str
    raw: str
    symbol: Optional[str] = None
    decimals: Optional[int] = None
    amount: Optional[str] = None
    #: The SDK's chain alias (``"niles"``) for ``network`` (the ledger code,
    #: ``"TRX-NILE"``), or ``None`` for a network this build does not know.
    chain: Optional[str] = None
    #: Raw units committed to THIS identity's own open resting orders on this
    #: partition (ADVISORY - the contract re-checks at fill). Orders already held
    #: (approved) are not counted again. ``"0"`` when unknown; see ``reserved_known``.
    reserved: str = "0"
    #: ``raw`` minus ``reserved`` (never below zero): what a new debit can use
    #: without stranding a resting order.
    available: Optional[str] = None
    #: ``False`` when the order book could not be read (or ``raw`` is not a plain
    #: integer), so ``reserved`` is not evidence of "nothing reserved".
    reserved_known: bool = False
    #: Raw units an APPROVED order holds out of the balance (``orderHold``).
    held: str = "0"

    @property
    def is_native(self) -> bool:
        return self.token == NATIVE_TOKEN_KEY


@dataclass(frozen=True)
class LedgerKey:
    """An authority on an identity, as the ledger stores it."""

    public_key: str
    key_type: str
    stake: int
    label: Optional[str]
    umid: Optional[str]
    #: Absolute ISO instant this key stops being able to sign, or ``None``.
    expire: Optional[str]
    scopes: Sequence[str]
    policy: Optional[Dict[str, Any]]

    @property
    def is_owner(self) -> bool:
        # Exact 100, not >=. A legacy read-only key carries stake 9000 and is
        # emphatically not an owner.
        return self.stake == 100

    @property
    def is_expired(self) -> bool:
        """Whether this key has lapsed.

        **A key with no ``expire`` NEVER expires** - it fails OPEN, matching
        the Activeledger engine, because almost every authority on every
        network predates the field and failing closed would report every
        identity as locked out.

        This is the exact OPPOSITE of a transfer proposal, where a missing
        ``expiresAt`` means already expired (fail CLOSED), because an undated
        proposal is precisely the unbounded pre-authorisation that control
        exists to stop.

        Both are correct. **Do not reconcile them.** Copying either onto the
        other silently disarms a security control.
        """
        if not self.expire:
            return False
        from datetime import datetime, timezone

        try:
            when = datetime.fromisoformat(self.expire.replace("Z", "+00:00"))
        except ValueError:
            # Unparseable. The engine treats this as not-expired (NaN loses
            # every comparison), so this does too - being stricter here than
            # the thing that actually enforces would report a key dead that
            # still signs.
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        # `<=`, not `<`: an expiry equal to now is already past, matching the
        # engine's own comparison.
        return when <= datetime.now(timezone.utc)


def _recipient_of(raw: Any) -> Optional[Dict[str, str]]:
    """A proposal's stored recipient, or None when absent or malformed."""
    if not isinstance(raw, dict) or not isinstance(raw.get("stream"), str):
        return None
    out = {"stream": raw["stream"]}
    for key in ("wallet", "toAddress"):
        if isinstance(raw.get(key), str):
            out[key] = raw[key]
    return out


def _proposal_from_doc(stream_id: str, doc: Optional[Dict[str, Any]]) -> Optional["TransferProposal"]:
    """A treasury proposal read off its stream document, or None when it is not one."""
    if doc is None or doc.get("requiresTreasury") is not True:
        return None
    return TransferProposal(
        id=stream_id,
        umid=doc.get("umid"),
        request=doc.get("request") or {},
        approved_by=doc.get("approved"),
        approved_at=doc.get("approvedAt"),
        proposed_by=doc.get("proposedBy"),
        voided_by=doc.get("voided"),
        voided_at=doc.get("voidedAt"),
        expires_at=doc.get("expiresAt"),
        entry=doc.get("entry") if isinstance(doc.get("entry"), str) else None,
        recipient=_recipient_of(doc.get("recipient")),
        tenant_fee=doc.get("tenantFee") if isinstance(doc.get("tenantFee"), dict) else None,
        invoice=_invoice_of(doc.get("invoice")),
    )


def _invoice_of(raw: Any) -> Optional[Dict[str, str]]:
    """An invoice-payment proposal's stored invoice (see ``pay_invoice``) as ``{"id", "wallet"}`` (both strings), else None."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not isinstance(raw.get("wallet"), str):
        return None
    return {"id": raw["id"], "wallet": raw["wallet"]}


@dataclass(frozen=True)
class TransferProposal:
    """A transfer held for a co-signature. **No money has moved.**"""

    id: str
    umid: Optional[str]
    request: Dict[str, Any]
    approved_by: Optional[str]
    approved_at: Optional[str]
    proposed_by: Optional[str]
    voided_by: Optional[str]
    voided_at: Optional[str]
    expires_at: Optional[str]
    #: ``"transfer"`` for an on-ledger transfer, ``"sign"`` for an L1 withdrawal,
    #: or the invoice-payment entry for an invoice paid from the balance
    #: (:meth:`VarnirClient.pay_invoice`; send never routes there).
    entry: Optional[str] = None
    #: Who an on-ledger transfer credits, as stored at the raise: ``stream``,
    #: plus ``wallet`` / ``toAddress`` when named. The contract restores these
    #: on confirm. ``None`` on a withdrawal, and on a transfer proposal raised
    #: before the ledger stored a recipient - void and resubmit that one.
    recipient: Optional[Dict[str, str]] = None
    #: The tenancy fee a co-sign raise holds in escrow (``state`` "held" until
    #: the confirm pays it to ``shard``); ``confirm_transfer`` names ``shard``
    #: as ``$o.tenant`` while it is held. ``None`` when none is held.
    tenant_fee: Optional[Dict[str, Any]] = None
    #: The invoice an invoice-payment proposal pays, as the ledger stored it at
    #: the raise: ``{"id", "wallet"}``. ``confirm_transfer`` names both again
    #: (``$o.invoice``, ``$o.wallet``), as the ledger requires. ``None`` on any
    #: other entry; an invoice-payment proposal without it cannot be confirmed
    #: (void it and pay again).
    invoice: Optional[Dict[str, str]] = None

    @property
    def is_expired(self) -> bool:
        """Whether this proposal can still be confirmed.

        **A proposal with no ``expires_at`` is ALREADY EXPIRED** - it fails
        CLOSED. An undated proposal is precisely the unbounded
        pre-authorisation this control exists to stop: confirming a proposal
        SKIPS the spending-policy check, so a stale one is a pre-approved
        payment at the original amount and recipient that ignores whatever
        limits the key has now.

        This is the OPPOSITE of :attr:`LedgerKey.is_expired`, which fails OPEN.
        Both are correct. Do not reconcile them.
        """
        if not self.expires_at:
            return True
        from datetime import datetime, timezone

        try:
            when = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        except ValueError:
            # Unparseable is not evidence it is live, and this guards a
            # payment. Fail closed.
            return True
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when <= datetime.now(timezone.utc)

    @property
    def is_settled(self) -> bool:
        """Single-use: consumed by being confirmed, or retired by being voided."""
        return bool(self.approved_by) or bool(self.voided_by)


@dataclass(frozen=True)
class TenantTransfer:
    """What a tenant-tagged ``transfer_on_ledger`` charged and where it wrote.

    ``shard_id`` is the tenant shard stream the transfer was tagged with.
    ``quote`` is ``{"fee", "total"}`` (raw amounts in the transfer's own asset;
    ``total`` is amount plus fee), plus ``"base"`` and ``"overlay"`` for a
    sub-tenant.
    """

    shard_id: str
    quote: Dict[str, str]


@dataclass(frozen=True)
class TenantFeeQuote:
    """The tenancy fee a member's send pays, per route, as :meth:`VarnirClient.quote_tenant_fee` returns it.

    Amounts are raw, in the smallest unit of the asset sent. ``transfer`` (a send that settles on the ledger, and an
    invoice payment) and ``withdrawal`` (an L1 withdrawal, W2) are each ``{"fee"}``, plus ``"base"`` (the parent's
    adjusted rate) and ``"overlay"`` (the sub's own) for a sub-tenancy.
    """

    #: The tenancy the sender's own membership record names (``tm.m``).
    tenant_id: str
    #: The sender's one valid shard of it.
    shard_id: str
    transfer: Dict[str, str]
    withdrawal: Dict[str, str]


@dataclass(frozen=True)
class SendResult:
    """What a ``send`` did - and it did not necessarily move money.

    Over the key's co-sign threshold the ledger records a PROPOSAL instead of
    executing. That is a SUCCESS carrying a hold, not an error: no exception is
    raised and a ``umid`` comes back, so code that treats "did not throw" as
    "money moved" reports a payment that has not happened.

    That is not a hypothetical - it is a bug this project shipped once, in the
    agent server, and it is why :attr:`settled` exists rather than leaving
    callers to check ``proposal is None`` for themselves.
    """

    umid: str
    proposal: Optional[TransferProposal] = None
    #: Which settlement path `send()` actually took: `'ledger'` when the
    #: recipient was a Varnir identity or an address of a Varnir wallet
    #: (moved by `transfer_on_ledger`, no L1 gas), `'l1'` when it went out
    #: over the chain (the pre-existing withdrawal path). Optional because
    #: `get_transfer_proposal`/a direct `transfer_on_ledger` call also
    #: produces a `SendResult` and does not set it - only `send()`'s own
    #: result is guaranteed to carry this.
    settled_on: Optional[str] = None
    #: The payout speed this L1 withdrawal asked for: ``send(speed=...)``, or
    #: ``"economy"`` when the caller omitted it. Set only on an L1 withdrawal
    #: that actually went out - ``None`` on a ledger settlement (no payout to
    #: speed up) and on a held proposal (nothing went out, and the speed is not
    #: carried into the proposal).
    #:
    #: Not acted on yet: every withdrawal goes out immediately and is charged
    #: at the Standard rate whatever this says.
    speed: Optional[str] = None
    #: Whether Varnir's API stored the speed choice. Set only when the caller
    #: passed ``speed`` explicitly (an omitted speed is the default and is sent
    #: nowhere), else ``None``. ``True`` on any 2xx - including "already
    #: recorded", since the first choice for a umid wins. ``False`` when the API
    #: was unreachable or refused it, or this client's key is not the
    #: identity's own onboarding key (the route accepts only that key).
    #:
    #: ``False`` never means the send failed. The money already moved; only
    #: the record of a preference nothing charges on yet is missing.
    speed_recorded: Optional[bool] = None
    #: Set when the send named this identity's tenancy shard: a tenant-tagged ledger transfer, or a member-paid L1
    #: withdrawal (W2: the tenancy's ``rates.withdrawal`` fee goes to the shard). ``None`` when it went untagged.
    tenant: Optional[TenantTransfer] = None
    #: Set when the ledger ACCEPTED and debited the payment but is holding it for
    #: 24 hours because it is this identity's first payment to that recipient
    #: (new-recipient protection). A success, not an error; nothing has gone out
    #: yet. Cancel it or speed it up with :meth:`VarnirClient.cancel_held_transfer`
    #: / :meth:`VarnirClient.speed_up_transfer`; :meth:`VarnirClient.wait_for_transfer`
    #: refuses a held payment at once rather than poll for a day.
    hold: Optional[TransferHold] = None

    @property
    def settled(self) -> bool:
        """True only when the money actually moved."""
        return self.proposal is None

    @property
    def held(self) -> bool:
        """True when it is waiting for a co-signature. NOTHING HAS MOVED."""
        return self.proposal is not None


class VarnirClient(
    ApiMixin,
    KeysMixin,
    WalletsMixin,
    CommerceMixin,
    OrdersMixin,
    HoldsMixin,
    RecoveryMixin,
    WalletCheckMixin,
):
    """A read client for one identity on one network."""

    def __init__(
        self,
        *,
        identity: str,
        network: str = "testnet",
        config: Optional[NetworkConfig] = None,
        private_key: Optional[str] = None,
        node_read_quorum: int = DEFAULT_NODE_READ_QUORUM,
        node_read_gateway_fallback: bool = False,
        strict_reserved_guard: bool = False,
        allow_single_node_invoice_reads: bool = False,
        allow_single_node_recovery_reads: bool = False,
    ) -> None:
        self.identity = identity
        self.config = config or network_config(network)
        #: Only needed for writes. A read client never holds key material.
        self.private_key = private_key
        #: Reads made straight from the ledger nodes (today: the tenant master,
        #: a sub-tenant's parent and this identity's ``tm`` for
        #: ``transfer_on_ledger(tenant=...)``, via ``POST /a/stream``) are
        #: read from one node (1) or accepted only when at least this many nodes agree.
        #: A whole number, at least 1 (1 = one node asked in order; 2+ = strict agreement).
        self.node_read_quorum = validate_quorum(node_read_quorum)
        #: When a node read cannot reach ``node_read_quorum``, read that stream
        #: through the gateways' ``/console/stream`` instead. Off by default: no
        #: gateway is contacted on the node-read path unless this is set.
        self.node_read_gateway_fallback = bool(node_read_gateway_fallback)
        #: The advisory reserved/available guard (``send``, ``transfer_on_ledger``,
        #: ``create_order``, ``build_swap``) reads this identity's open orders. By
        #: default a failure to read them lets the operation PROCEED (logged): fund
        #: safety is the contract's. Set this to refuse instead (``NODE_UNREACHABLE``).
        self.strict_reserved_guard = bool(strict_reserved_guard)
        #: Invoice reads (pay-to address, token registry, retry lookups) need 2 agreeing nodes
        #: unless the configured invoices contract is the testnet's. Set this to read them with
        #: ``node_read_quorum`` alone: ONLY for a private dev/test ledger with one node.
        self.allow_single_node_invoice_reads = bool(allow_single_node_invoice_reads)
        #: Social recovery reads (a guardian config, a record's approvals and withdraw counts, the bond in force)
        #: need 2 agreeing ledger nodes whatever ``node_read_quorum`` says, testnet included. Set this to read them
        #: with ``node_read_quorum`` alone: ONLY for a private dev/test ledger with one node.
        self.allow_single_node_recovery_reads = bool(allow_single_node_recovery_reads)
        #: Holds this client's own sends reported, by umid, so a later
        #: ``wait_for_transfer(umid)`` given only the string still refuses with
        #: ``WITHDRAWAL_HELD``. ``speed_up_transfer`` (on release) and
        #: ``cancel_held_transfer`` forget them, as does seeing one released;
        #: bounded by age (24 h) and a cap (see ``_remember_hold``).
        self._known_holds: Dict[str, Tuple[TransferHold, float]] = {}
        self._known_hold_umids: Dict[str, str] = {}

    @classmethod
    def for_public_key(
        cls, public_key: str, *, network: str = "testnet"
    ) -> "VarnirClient":
        """A client for the identity a public key owns.

        The identity id is derived, not looked up - see
        :func:`varnir.keys.compute_identity` - so this needs no network call
        and works before the identity has ever been onboarded.
        """
        return cls(identity=compute_identity(public_key), network=network)

    # -- raw state ---------------------------------------------------------

    def get_identity_stream(self) -> Dict[str, Any]:
        """The identity's ledger stream document, exactly as stored."""
        return gateway_get(
            self.config.gateways, f"/console/stream/{self.identity}"
        )

    def identity_exists(self) -> bool:
        """Whether this identity is on the ledger.

        Asks the gateway's ``/identity/<id>/exists`` route, as the reference
        client does. Reading the stream document instead is wrong: a missing
        stream comes back as ``{"notFound": true}``, which is not an error.
        """
        try:
            body = gateway_get(
                self.config.gateways, f"/identity/{quote(self.identity)}/exists"
            )
        except VarnirError:
            return False
        return isinstance(body, dict) and body.get("exists") is True

    # -- tokens ------------------------------------------------------------

    def list_tokens(self) -> List[VarnirToken]:
        """Every token this network credits, from the on-ledger registry."""
        doc = gateway_get(
            self.config.gateways,
            f"/console/stream/{self.config.token_registry_stream}",
        )
        return self._registry_tokens(doc)

    @staticmethod
    def _registry_tokens(doc: Dict[str, Any]) -> List[VarnirToken]:
        """The registry stream document as tokens (one parser for ``list_tokens`` and the
        invoice path, which reads the stream from the nodes)."""
        out: List[VarnirToken] = []
        for network, entries in (doc.get("tokens") or {}).items():
            for address, meta in (entries or {}).items():
                meta = meta or {}
                out.append(
                    VarnirToken(
                        network=network,
                        address=address,
                        symbol=meta.get("symbol"),
                        decimals=meta.get("decimals"),
                        enabled=meta.get("enabled") is not False,
                    )
                )
        return out

    def get_token(self, network: str, address: str) -> Optional[VarnirToken]:
        """One token from the registry, or ``None``."""
        wanted = address.lower()
        for token in self.list_tokens():
            if token.network.lower() == network.lower() and token.address.lower() == wanted:
                return token
        return None

    # -- balances ----------------------------------------------------------

    def get_balances(self) -> List[VarnirBalance]:
        """Every partition this identity holds: the L2 running totals the ledger
        maintains as deposits are credited, already summed across however many
        wallets fed them (L2, not a live RPC call against a wallet's L1 balance).

        ``raw`` is always exact. A failure to read the token registry degrades
        the symbol and decimals to unknown rather than failing the call - the
        amounts are still correct without it.

        ``reserved`` / ``available`` are the ADVISORY phantom-order guard's
        numbers: what THIS identity has committed to its own open resting orders,
        per partition, read from the public order book. Best-effort - a failed
        book fetch does not fail the balances (``raw`` is still exact), so
        ``reserved_known`` is ``False`` and ``reserved`` ``"0"`` (not evidence of
        "nothing reserved"). An approved order's give is already out of the
        balance (``held``), so it is not reserved a second time; a partition that
        is ONLY held is listed with a ``"0"`` balance.
        """
        stream = self.get_identity_stream()
        # One registry read for the whole set, and a failure to read it must not
        # fail the balances themselves - raw amounts are still exact without it;
        # only the scale and ticker go unknown.
        try:
            registry = self.list_tokens()
        except Exception:
            registry = []
        try:
            reserved_map: Optional[Dict[str, int]] = self._reserved_by_partition(
                held_order_hashes(stream)
            )
        except Exception as error:
            reserved_map = None
            self._warn_advisory_reserved("getBalances", error)
        held_map = held_by_partition(stream)

        # Every partition with a balance, plus any that is only held.
        partitions: Dict[str, Dict[str, Any]] = {}
        for ledger_code, tokens in (stream.get("layer2") or {}).items():
            partitions[ledger_code] = dict(tokens or {})
        for key in held_map:
            ledger_code, _, token = key.partition(":")
            partitions.setdefault(ledger_code, {}).setdefault(token, {"balance": "0"})

        balances: List[VarnirBalance] = []
        for ledger_code, tokens in partitions.items():
            chain_alias = chain_from_ledger_code(ledger_code)
            for token, data in tokens.items():
                raw = str((data or {}).get("balance") or "0")
                key = f"{ledger_code}:{token}"
                held = str(held_map.get(key, 0))
                reserved_raw = (reserved_map or {}).get(key, 0)
                raw_big = _plain_int(raw)
                available_big = raw_big - reserved_raw if raw_big is not None and raw_big > reserved_raw else 0
                reserved = str(reserved_raw if raw_big is not None else 0)
                available = raw if raw_big is None else str(available_big)
                reserved_known = reserved_map is not None and raw_big is not None
                common: Dict[str, Any] = dict(
                    network=ledger_code,
                    token=token,
                    raw=raw,
                    chain=chain_alias,
                    reserved=reserved,
                    available=available,
                    reserved_known=reserved_known,
                    held=held,
                )

                if token == NATIVE_TOKEN_KEY:
                    cfg = chain_config(chain_alias) if chain_alias else None
                    balances.append(
                        VarnirBalance(
                            symbol=cfg.native_symbol if cfg else ledger_code,
                            decimals=cfg.native_decimals if cfg else None,
                            amount=from_raw_amount(raw, cfg.native_decimals) if cfg else None,
                            **common,
                        )
                    )
                    continue

                # The registry is the only correct source for a token's scale.
                meta = next(
                    (
                        entry
                        for entry in registry
                        if entry.network.lower() == ledger_code.lower()
                        and normalise_token_address(entry.address) == normalise_token_address(token)
                    ),
                    None,
                )
                legacy = None if meta else _LEGACY_SYMBOL_DECIMALS.get(token.upper())
                decimals = (
                    meta.decimals
                    if meta is not None and meta.decimals is not None
                    else (legacy[1] if legacy else None)
                )
                symbol = (
                    meta.symbol
                    if meta is not None and meta.symbol is not None
                    else (legacy[0] if legacy else token)
                )
                balances.append(
                    VarnirBalance(
                        symbol=symbol,
                        decimals=decimals,
                        amount=None if decimals is None else from_raw_amount(raw, decimals),
                        **common,
                    )
                )
        return balances

    # -- keys --------------------------------------------------------------

    def get_identity_meta(self) -> Dict[str, Any]:
        """The identity's meta document - authorities live here, not on the
        plain stream (see :meth:`get_identity_stream`) - read straight off the
        ledger via a gateway, not through any scanner-side index.
        """
        return gateway_get(
            self.config.gateways, f"/console/stream/{quote(self.identity, safe='')}%3Astream"
        )

    @staticmethod
    def _require_stream_doc(doc: Any, what: str) -> Dict[str, Any]:
        """Fail closed on a missing/unreadable read.

        A gateway answers a not-found or error condition with a bare string,
        or with a ``{notFound}``/``{error}`` object, rather than raising.
        Reading fields off either silently yields nothing, which would make a
        transient node failure indistinguishable from "this identity has no
        keys". Ported from ``VarnirClient.requireStreamDoc`` in
        ``chain-client``.
        """
        if not isinstance(doc, dict):
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"{what} could not be read: the gateway answered {doc!r}.",
            )
        if doc.get("notFound") or doc.get("error"):
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"{what} could not be read: "
                f"{doc.get('error') or 'the gateway reported it as not found'}.",
            )
        return doc

    def list_ledger_keys(self) -> List[LedgerKey]:
        """Every authority on this identity, with its scopes, policy and expiry.

        Two INDEPENDENT gateway reads, joined on the key hash: the authorities
        come from the identity's meta document (``:stream``), the
        ``restrictions`` (scopes/policy) from its plain stream state. Each may
        be served by a different node, so right after a key mutation the two
        can reflect different points in time - a caller that needs the
        attached scopes/policy immediately after a mutation should re-read
        until the expected shape appears rather than trust the first result.
        Ported from ``VarnirClient.listLedgerKeys`` in ``chain-client``.
        """
        # Both reads are issued whichever fails (the reference reads them in
        # parallel); the first failure is the one raised.
        failure: Optional[BaseException] = None
        raw_meta: Any = None
        raw_state: Any = None
        try:
            raw_meta = self.get_identity_meta()
        except Exception as error:
            failure = error
        try:
            raw_state = self.get_identity_stream()
        except Exception as error:
            failure = failure or error
        if failure is not None:
            raise failure
        meta = self._require_stream_doc(
            raw_meta, f"list_ledger_keys: the authorities for '{self.identity}'"
        )
        state = self._require_stream_doc(
            raw_state, f"list_ledger_keys: the stream state for '{self.identity}'"
        )
        authorities = meta.get("authorities") or []
        restrictions = state.get("restrictions") or {}

        keys: List[LedgerKey] = []
        for authority in authorities:
            public = authority.get("public")
            if not isinstance(public, str):
                continue
            # Prefer the authority's own `hash` (present on real ledger
            # authorities); fall back to sha256(public) hex, matching
            # ActiveCrypto.Hash.getHash(public)'s default algorithm/encoding -
            # the key Varnir.Keys' commit() writes state.restrictions under.
            key_hash = authority.get("hash") or _key_hash_hex(public)
            entry = restrictions.get(key_hash) or {}
            expire = authority.get("expire")
            keys.append(
                LedgerKey(
                    public_key=public,
                    key_type=authority.get("type", ""),
                    stake=int(authority.get("stake") or 0),
                    label=authority.get("label"),
                    umid=authority.get("umid"),
                    expire=expire if isinstance(expire, str) and expire else None,
                    scopes=list(entry.get("scopes") or []),
                    policy=entry.get("policy"),
                )
            )
        return keys

    def find_ledger_key(self, public_key: str) -> Optional[LedgerKey]:
        """The authority matching a public key, across representations.

        Uses :func:`varnir.keys.same_public_key`, which is the only correct way
        to compare: the ledger stores the on-wire form, a caller usually holds
        the tagged one, and base64 must never be case-folded.
        """
        for key in self.list_ledger_keys():
            if same_public_key(key.public_key, public_key):
                return key
        return None


    # -- writes ------------------------------------------------------------

    def _require_key(self, what: str) -> str:
        if not self.private_key:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{what} needs a private key: construct the client with "
                f"private_key=... A read client deliberately holds none.",
            )
        return self.private_key

    def _submit(
        self,
        tx: Dict[str, Any],
        *,
        sig_key: str,
        self_sign: bool = False,
        entry_label: Optional[str] = None,
        on_signed: Optional[Callable[[str, str], None]] = None,
    ):
        """Serialise once, sign those exact bytes, submit them unchanged.

        The serialised string is what gets signed AND what gets sent.
        Re-serialising between the two is not guaranteed to reproduce the same
        bytes, and the bytes are the signed message. ``on_signed`` is called with
        the signed ``$tx`` bytes and the whole entry as sent, before it is sent
        (``create_invoice`` derives the entry's umids from them).
        """
        from .signing import sign_payload as _sign

        # Key check FIRST. A read client has no key and no business being here,
        # and "you need a private key" is a far better answer than an
        # ImportError about canonical JSON, which is true but useless.
        private_key = self._require_key("this call")

        try:
            from activeledger import canonical_json
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "signing needs the 'activeledger' package for canonical JSON - "
                "it is a declared dependency, so this usually means a partial "
                "install"
            ) from exc

        message = canonical_json(tx)
        signature = _sign(message, private_key)
        body = canonical_json(envelope(tx, {sig_key: signature}, self_sign=self_sign))
        if on_signed is not None:
            on_signed(message, body)
        if entry_label is not None:
            # A write to a shared stream (a tenant's shard) enters at the node
            # the label picks, so it does not race the other writers of it.
            return send_to_stream_node(self.config.ledger_nodes, body, label=entry_label)
        return send_to_any_node(self.config.ledger_nodes, body)

    def send(
        self,
        *,
        chain: str,
        amount: str,
        to: Optional[str] = None,
        token: str = NATIVE_TOKEN_KEY,
        fixed_expire_at: Optional[int] = None,
        settlement: str = "auto",
        ref: Optional[str] = None,
        repeat: bool = False,
        speed: Optional[str] = None,
        max_tenant_fee: Optional[str] = None,
    ) -> SendResult:
        """Move money, choosing where it settles per ``settlement`` (default
        ``"auto"``). Ported from the TypeScript reference's own ``send()`` -
        see its doc comment in ``varnir-client.ts`` for the exact rules this
        mirrors:

        * ``"auto"``   settle on the ledger (no L1 gas) when ``to`` is a
          Varnir identity, or an address of a Varnir wallet whose owner can
          still be credited; otherwise fall back to the L1 path below. A
          lookup outage, or a wallet whose owner was recovered to a
          successor identity, also falls back here - ``"auto"`` never blocks
          a payment on the ledger route not being available.
        * ``"l1"``     always withdraw over the chain, exactly as this method
          always did before ``settlement`` existed. The address lookup is
          never even attempted.
        * ``"ledger"`` only ever settle on the ledger; refuses
          (``VALIDATION``, nothing sent) rather than fall back to L1,
          including on a lookup failure or a recovered-identity refusal.

        Every result carries :attr:`SendResult.settled_on` so a caller can
        tell which path was actually taken.

        **Check :attr:`SendResult.settled` before reporting success**, on
        EITHER path: over the signing key's co-sign threshold this returns a
        HELD proposal rather than moving anything, and does so WITHOUT
        raising. See :class:`SendResult`.

        ``fixed_expire_at`` makes a retry safe: the same value rebuilds
        identical bytes and so an identical umid, which the ledger dedupes.
        Retrying without it produces a new umid - a second payment.

        ``ref`` distinguishes an otherwise-identical payment for the
        repeat-payment guard's fingerprint - two sends that differ only in
        ``ref`` are not a repeat. Any key may set it; outside 1-256 characters
        it raises :attr:`VarnirErrorCode.VALIDATION` before any request is
        made. ``repeat`` deliberately resends an identical payment made in the
        last 10 minutes - only the stake-100 owner key may set it, else the
        ledger refuses with :attr:`VarnirErrorCode.NOT_OWNER`.

        ``speed`` is how quickly an L1 withdrawal should go out - one of
        :data:`PAYOUT_SPEEDS` (``"economy"``, the default when omitted;
        ``"standard"``; ``"instant"``). A send that settles on the ledger
        ignores it. Payout speeds are not built on the network yet: every
        withdrawal still goes out immediately and is charged at the Standard
        rate, so the choice is only recorded - see :attr:`SendResult.speed` and
        :attr:`SendResult.speed_recorded`. It is never part of the signed
        transaction (not the ``$tx``, the umid or the repeat fingerprint); an
        EXPLICIT speed is recorded with Varnir's API in a separate, best-effort
        request after the withdrawal is accepted, and an omitted one sends
        nothing extra. An unknown value raises
        :attr:`VarnirErrorCode.VALIDATION` before anything is sent, whichever
        route the send would have taken.

        ``max_tenant_fee`` (smallest unit; optional, HIGHLY RECOMMENDED) is the
        most tenancy fee a member agreed to, signed as the fee bound. On the
        ledger route see :meth:`transfer_on_ledger`. An L1 withdrawal by a
        member names its shard too (W2, member-paid) and the cap bounds the
        tenancy's ``withdrawal`` fee, which differs from its ``transfer`` fee:
        quote both with :meth:`quote_tenant_fee` and pass the one for the route
        the send takes (pin ``settlement``), or the larger when the route is
        not known. A cap below the fee quoted at build time is refused before
        signing (VALIDATION) on either route.
        """
        # Checked before anything - including the key check and the address
        # lookup - so a bad speed never gets as far as a request.
        speed = _validate_payout_speed(speed)
        # Fail fast on a read client before doing any lookup work - the same
        # answer it would eventually reach via `_submit`, without a wasted
        # network round trip first.
        self._require_key("send")
        _validate_ref(ref, "send")

        # The destination must be a well-formed address for THIS network before
        # the by-address lookup, the ledger or a signature sees it (core
        # contract 5.2). An identity id is a ledger target, not an L1 address,
        # unless the caller pinned "l1".
        # A send with no destination is refused outright: there is nothing to
        # validate, and it must never reach a broadcast.
        if to is None:
            raise VarnirError(VarnirErrorCode.VALIDATION, "send() needs a destination (to)")
        if settlement == "l1" or not is_identity_id(to):
            assert_valid_l1_address(chain, to)

        if settlement == "l1":
            return self._send_on_l1(
                chain=chain,
                amount=amount,
                to=to,
                token=token,
                fixed_expire_at=fixed_expire_at,
                ref=ref,
                repeat=repeat,
                speed=speed,
                max_tenant_fee=max_tenant_fee,
            )

        if to is not None and is_identity_id(to):
            moved = self.transfer_on_ledger(
                chain=chain,
                amount=amount,
                to_identity=to,
                token=token,
                fixed_expire_at=fixed_expire_at,
                ref=ref,
                repeat=repeat,
                max_tenant_fee=max_tenant_fee,
            )
            return replace(moved, settled_on="ledger")

        cfg = chain_config(chain)
        owner: Optional[str] = None
        wallet_id: Optional[str] = None
        if to is not None:
            try:
                found = gateway_get(
                    self.config.gateways,
                    f"/wallets/by-address/{quote(cfg.ledger_code)}/{quote(to)}",
                )
                if isinstance(found, dict):
                    owner = found.get("owner")
                    wallet_id = found.get("id")
            except Exception as error:
                # 404 = not a Varnir address. Any other failure: 'auto' must
                # not block a payment on a lookup outage, but 'ledger' must
                # never fall back to L1.
                if settlement == "ledger" and not _is_not_found(error):
                    raise

        if owner and wallet_id:
            try:
                moved = self.transfer_on_ledger(
                    chain=chain,
                    amount=amount,
                    to_identity=owner,
                    token=token,
                    wallet=wallet_id,
                    to_address=to,
                    fixed_expire_at=fixed_expire_at,
                    ref=ref,
                    repeat=repeat,
                    max_tenant_fee=max_tenant_fee,
                )
                return replace(moved, settled_on="ledger")
            except Exception as error:
                # The wallet's owner has been recovered to a new identity. On
                # L1 the deposit lands and is swept to the new identity, so
                # 'auto' goes there.
                message = getattr(error, "message", None) or str(error)
                if settlement == "ledger" or "Identity recovered" not in message:
                    raise
                return self._send_on_l1(
                    chain=chain,
                    amount=amount,
                    to=to,
                    token=token,
                    fixed_expire_at=fixed_expire_at,
                    ref=ref,
                    repeat=repeat,
                    speed=speed,
                    max_tenant_fee=max_tenant_fee,
                )

        if settlement == "ledger":
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{to} is not a Varnir identity or wallet on {chain}, and "
                f"settlement 'ledger' does not allow L1",
            )
        return self._send_on_l1(
            chain=chain,
            amount=amount,
            to=to,
            token=token,
            fixed_expire_at=fixed_expire_at,
            ref=ref,
            repeat=repeat,
            speed=speed,
            max_tenant_fee=max_tenant_fee,
        )

    def _send_on_l1(
        self,
        *,
        chain: str,
        amount: str,
        to: Optional[str],
        token: str,
        fixed_expire_at: Optional[int],
        ref: Optional[str] = None,
        repeat: bool = False,
        speed: Optional[str] = None,
        max_tenant_fee: Optional[str] = None,
        retry_of: Optional[LedgerRejection] = None,
    ) -> SendResult:
        """The pre-existing L1 withdrawal path - ``$entry: 'sign'``.

        A MEMBER of a tenancy (:func:`varnir.tenant_tag.identity_tenancy`, the
        rule :meth:`transfer_on_ledger` tags by) names its shard UNSIGNED in
        ``$o.tenant`` with the fee bound ``$i.owner.tenant = {version,
        [parentVersion,] [maxFee]}`` (:func:`varnir.tenant_tag.build_member_withdrawal`,
        W2): with tag-free fees on, the member pays Varnir's price from its own
        credits and the tenancy's ``withdrawal`` fee goes to the shard. With
        them off the ledger refuses the shard (a switch-off refusal) and the
        plain withdrawal is sent once more, remembered for
        :data:`TAG_FREE_OFF_MEMORY_S` as for a transfer. ``retry_of`` is set on
        the one rebuild that names the shard after a remembered switch-off went
        stale: the refusal that started it, raised as is (no second send) when
        the fresh reads find no usable tenancy.

        Called directly when ``settlement: 'l1'``, and as the fallback from
        ``send()``'s ledger-routing logic in every other case. This is what
        ``send()`` alone used to do, before ``settlement`` existed - see its
        own doc comment for everything about the L1 path itself (native vs
        token, the co-sign/treasury proposal case).

        ``amount`` is a HUMAN DECIMAL string - scaled to raw smallest units
        here, once, against the chain's native decimals or (for a token) the
        on-ledger registry's decimals for it. An unknown token is refused
        rather than scaled against a guess.
        """
        cfg = chain_config(chain)
        token_key = NATIVE_TOKEN_KEY
        decimals = cfg.native_decimals
        if token != NATIVE_TOKEN_KEY:
            normalised = normalise_token_address(token)
            described = self.get_token(cfg.ledger_code, normalised)
            if described is None or described.decimals is None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"{token} is not in the token registry for {chain}, so its "
                    f"decimals are unknown and an amount cannot be scaled safely. "
                    f"Use list_tokens() to see what this network credits.",
                )
            token_key = normalised
            decimals = described.decimals

        raw_amount = to_raw_amount(amount, decimals)

        def plain_tx() -> Dict[str, Any]:
            return send_tx(
                identity=self.identity,
                network=cfg.ledger_code,
                token=token_key,
                amount=raw_amount,
                to=to,
                contract=contract_ref(self.config.contracts["cryptoTransfer"]),
                namespace=self.config.namespace,
                fixed_expire_at=fixed_expire_at,
                ref=ref,
                repeat=repeat,
            )

        # A member names its shard (W2); everyone else sends the plain withdrawal.
        member, remembered, own_docs = self._build_own_withdrawal(plain_tx(), raw_amount, max_tenant_fee)
        if retry_of is not None and member is None:
            raise retry_of
        # Advisory phantom-order guard: don't let a withdrawal strand this
        # identity's own open resting orders. Best-effort - see
        # _assert_within_available. A member's withdrawal also debits the
        # tenancy fee, in the same asset.
        self._assert_within_available(
            cfg.ledger_code,
            token_key,
            str(int(raw_amount) + int(member["quote"]["fee"])) if member else raw_amount,
            "send",
        )
        sent_member = member
        try:
            # A member's withdrawal writes the tenancy's shard: it enters at the
            # tenant family's node, as a tagged transfer does.
            if member is not None:
                response = self._submit(member["tx"], sig_key=self.identity, entry_label=member["entryLabel"])
            else:
                response = self._submit(plain_tx(), sig_key=self.identity)
        except LedgerRejection as error:
            # Plain only because a switch-off refusal was remembered, and refused
            # "name its shard": the switch has since been turned on. Forget it and
            # build the withdrawal again, naming the shard (fresh reads), once.
            if member is None and remembered and NAME_ITS_SHARD.search(error.message or ""):
                self._tag_free_off = None
                if retry_of is not None or error.after_transport_failure:
                    raise
                return self._send_on_l1(
                    chain=chain,
                    amount=amount,
                    to=to,
                    token=token,
                    fixed_expire_at=fixed_expire_at,
                    ref=ref,
                    repeat=repeat,
                    speed=speed,
                    max_tenant_fee=max_tenant_fee,
                    retry_of=error,
                )
            # Refused only because tag-free fees are off: the plain withdrawal,
            # once, as before. Never after a transport failure (the first may
            # have committed). Refused again (the switch is on): the first
            # refusal is raised.
            if member is None or error.after_transport_failure or not is_switch_off_tag_refusal(error.message):
                raise
            try:
                response = self._submit(plain_tx(), sig_key=self.identity)
            except LedgerRejection as second:
                if NAME_ITS_SHARD.search(second.message or ""):
                    raise error from None
                raise
            sent_member = None
            self._tag_free_off = (time.time() + TAG_FREE_OFF_MEMORY_S, _tm_key(own_docs[3]))
        result = self._read_send_response(response, "l1")
        if sent_member is not None:
            result = replace(
                result, tenant=TenantTransfer(shard_id=sent_member["shardId"], quote=sent_member["quote"])
            )
        if result.proposal is not None:
            # Held for co-sign: nothing went out, so there is no payout to
            # speed up and nothing is recorded. The proposal does not carry
            # the speed either.
            return replace(result, settled_on="l1")

        result = replace(result, settled_on="l1", speed=speed or _DEFAULT_PAYOUT_SPEED)
        # Held for 24 hours (first payment to this address). The debit happened
        # and the presign exists, so the speed is still recorded below - it
        # applies once the hold is released.
        if result.hold is not None:
            self._remember_hold(result.umid, result.hold)
        # Only an EXPLICIT choice is recorded. An omitted speed is the default
        # and sends no extra request, so existing callers' traffic is unchanged.
        if speed is not None:
            result = replace(
                result, speed_recorded=self._record_withdrawal_speed(result.umid, speed)
            )
        return result

    #: How long, in seconds, :meth:`_record_withdrawal_speed` waits before its
    #: one retry. A class attribute only so tests can shorten it; not public API.
    _withdrawal_speed_retry_delay: float = 2.0

    def _record_withdrawal_speed(self, umid: str, speed: str) -> bool:
        """Record the payout speed chosen for an L1 withdrawal that went out:
        ``POST /api/withdrawals/speed``, body exactly ``{"umid":…,"speed":…}``
        (that string is what is signed and sent), route tag
        ``"POST /api/withdrawals/speed"``. Mirrors the reference's
        ``recordWithdrawalSpeed``.

        BEST-EFFORT, AND NEVER RAISES. It runs after the ledger accepted the
        withdrawal, so the money has already moved; failing ``send()`` here
        would invite the caller to send again. True on any 2xx (the API keeps
        the first choice for a umid and answers 200 to a repeat too), False on
        anything else:

        * 503 (the API could not read the identity yet) or a network error /
          timeout: retried ONCE after :attr:`_withdrawal_speed_retry_delay`.
        * 429, 401, 400, anything else: given up at once.

        WHICH KEY SIGNS. The route derives the identity from the signing public
        key and accepts only the identity's OWN onboarding key. So this signs
        with the ledger key that just signed the withdrawal (``private_key``),
        never with an attached :meth:`use_api_key` key - that is a separate
        off-ledger authority that hashes to no identity, and the route would
        refuse it. A client whose ``private_key`` is a secondary ledger
        authority cannot satisfy the route either; the request is still
        attempted (the route is the authority on who may record) and this
        returns False.
        """
        try:
            private_key = self.private_key
            # Unreachable after a send (which needs the ledger key), but never raise here.
            if not private_key:
                return False
            signing_key = KeyPairHex(private_key, public_key_for_private_key(private_key))
            body = json_body(umid=umid, speed=speed)
            url = f"{self.config.api_base_url.rstrip('/')}/api/withdrawals/speed"
            for attempt in range(2):
                if attempt > 0:
                    time.sleep(type(self)._withdrawal_speed_retry_delay)
                # Signed per attempt: the timestamp is part of the signed
                # message and the API refuses one more than 5 minutes off.
                request = urllib.request.Request(
                    url,
                    data=body.encode("utf-8"),
                    method="POST",
                    headers={
                        "content-type": "application/json",
                        **api_key_auth_headers(_WITHDRAWAL_SPEED_ROUTE_TAG, body, signing_key),
                    },
                )
                try:
                    with urllib.request.urlopen(  # noqa: S310
                        request, timeout=_WITHDRAWAL_SPEED_TIMEOUT
                    ) as response:
                        return 200 <= response.status < 300
                except urllib.error.HTTPError as exc:
                    if exc.code != 503:
                        return False
                except (urllib.error.URLError, OSError, TimeoutError):
                    pass  # Network error or timeout: fall through to the one retry.
            return False
        except Exception:
            return False

    def transfer_on_ledger(
        self,
        *,
        chain: str,
        amount: str,
        to_identity: str,
        token: str = NATIVE_TOKEN_KEY,
        wallet: Optional[str] = None,
        to_address: Optional[str] = None,
        fixed_expire_at: Optional[int] = None,
        ref: Optional[str] = None,
        repeat: bool = False,
        tenant: Optional[Dict[str, str]] = None,
        max_tenant_fee: Optional[str] = None,
    ) -> SendResult:
        """An L2 credit to another identity. Same hold semantics as :meth:`send`.

        With no ``tenant`` (and from :meth:`send`), the SDK reads this identity's
        own stream and, when its membership record names a tenancy (``tm.m``)
        that is live, not stopped, in ``membership`` signing and still counts it
        a member (:func:`varnir.tenant_tag.identity_tenancy`, the ledger's rule),
        names its one valid shard: with ``max_tenant_fee`` the tagged form
        below with that cap as ``maxFee``, without it the tag-free form
        (``{version}``, no id, no bound). Anyone else sends untagged, as before. A
        self-added tag the ledger refuses only because tag-free fees are off
        (:data:`varnir.tenant_tag.SWITCH_OFF_TAG_REFUSALS`) is sent once more
        untagged. Own stream unreadable: untagged; tenancy unreadable:
        ``TENANT_READ_FAILED``. ``max_tenant_fee`` (smallest unit): a tagged
        transfer signs it as its fee bound (``maxFee``); one below the quoted
        fee is refused before signing (VALIDATION). Optional, HIGHLY
        RECOMMENDED (pass the fee the user saw). The ledger: no cap, the send
        processes (refused if the fee is above 3% of the amount, refused right after a
        fee rise until a cap is signed); fee <= cap, it processes; fee > cap,
        it fails. With no cap a self-added tag is sent in the tag-free form
        (no ``id``, no bound).

        ``tenant={"id": <64 hex>}`` tags the transfer for a tenant (or
        sub-tenant) this identity is a MEMBER of, in the tenant's ``membership``
        signing mode: the SDK reads the tenant master (and a sub-tenant's
        parent) and this identity's own membership record straight from the
        public ledger nodes, builds the tagged transfer exactly as the tenant
        gateway's ``/v1/prepare`` would, signs it with this identity's key only
        and sends it to the ledger nodes itself, entering at the tenant
        family's node. No tenant gateway is involved. The tenant fee is charged
        on top of ``amount``, in the same asset; ``result.tenant.quote`` says
        how much. Refused before anything is signed: ``TENANT_NOT_MEMBER`` (no
        record or revoked; no membership lease), ``TENANT_NEEDS_GATEWAY`` (a ``live``
        tenant), ``TENANT_READ_FAILED`` (the nodes did not agree; it never means
        "not a member"), ``NOT_FOUND``, ``CONTRACT_REJECTED`` (suspended),
        ``VALIDATION``. Node reads use ``node_read_quorum`` (default 1: one node, in order; 2 or more = that many must agree)
        ; the gateways are asked only as a fallback and
        only with ``node_read_gateway_fallback=True``. ``ledger_nodes`` must
        list the network's nodes in the gateways' order, since the entry node
        is chosen by position.

        ``wallet``, when given, is the recipient's own WALLET stream id - set
        by :meth:`send` when ``to_identity`` was resolved from an L1 address
        rather than named directly, so the contract can confirm the wallet's
        owner still matches before crediting it. ``to_address``, when given,
        is the L1 address this transfer stands in for - audit/display only.
        Both are forwarded to :func:`transfer_on_ledger_tx` verbatim; see its
        doc comment for exactly where each is written.

        ``amount`` is a HUMAN DECIMAL string - scaled to raw smallest units
        here, once, exactly like :meth:`send`'s own L1 path. See
        :func:`varnir.amounts.to_raw_amount`.

        ``ref`` and ``repeat`` are the repeat-payment guard's fields - see
        :meth:`send`'s doc comment for exactly what each does; validated
        before any request is made, the same way.
        """
        _validate_ref(ref, "transferOnLedger")
        cfg = chain_config(chain)
        token_key = NATIVE_TOKEN_KEY
        decimals = cfg.native_decimals
        if token != NATIVE_TOKEN_KEY:
            normalised = normalise_token_address(token)
            described = self.get_token(cfg.ledger_code, normalised)
            if described is None or described.decimals is None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"{token} is not in the token registry for {chain}, so its "
                    f"decimals are unknown and an amount cannot be scaled safely. "
                    f"Use list_tokens() to see what this network credits.",
                )
            token_key = normalised
            decimals = described.decimals

        raw_amount = to_raw_amount(amount, decimals)
        capped = max_tenant_fee is not None
        own_docs = self._own_tenancy_docs(capped) if tenant is None else None
        remembered = own_docs is _TAG_FREE_OFF_REMEMBERED
        if remembered:
            own_docs = None
        if own_docs is not None:
            tenant = {"id": own_docs[0]}
        if tenant is None:
            # Advisory phantom-order guard (best-effort) - see
            # _assert_within_available. (A tagged transfer is checked once its
            # fee is known.)
            self._assert_within_available(cfg.ledger_code, token_key, raw_amount, "transferOnLedger")
        def tagged(own: Optional[tuple], named: Dict[str, str], retry_of: Optional[LedgerRejection] = None) -> SendResult:
            return self._transfer_tenant_tagged(
                own_docs=own,
                retry_of=retry_of,
                max_tenant_fee=max_tenant_fee,
                tenant=named,
                ledger_code=cfg.ledger_code,
                token_key=token_key,
                raw_amount=raw_amount,
                to_identity=to_identity,
                wallet=wallet,
                to_address=to_address,
                fixed_expire_at=fixed_expire_at,
                ref=ref,
                repeat=repeat,
            )

        if tenant is not None:
            return tagged(own_docs, tenant)

        tx = transfer_on_ledger_tx(
            identity=self.identity,
            network=cfg.ledger_code,
            token=token_key,
            amount=raw_amount,
            to_identity=to_identity,
            contract=contract_ref(self.config.contracts["cryptoTransfer"]),
            namespace=self.config.namespace,
            wallet=wallet,
            to_address=to_address,
            fixed_expire_at=fixed_expire_at,
            ref=ref,
            repeat=repeat,
        )
        try:
            response = self._submit(tx, sig_key=self.identity)
        except LedgerRejection as error:
            # Untagged only because a switch-off refusal was remembered, and
            # refused "name its shard": the switch has since been turned on.
            # Forget it and build the transfer again, tagged (fresh reads), once.
            if not remembered or not NAME_ITS_SHARD.search(error.message or ""):
                raise
            self._tag_free_off = None
            if error.after_transport_failure:
                raise
            # No usable tenancy on the fresh read: the refusal, with no second send.
            again = self._own_tenancy_docs(capped)
            if not isinstance(again, tuple):
                raise
            return tagged(again, {"id": again[0]}, error)
        return self._finish_ledger_transfer(self._read_send_response(response, "l2"))

    def _finish_ledger_transfer(self, result: SendResult) -> SendResult:
        """A first payment to a new recipient is escrowed in an ``l2.hold`` instead
        of credited; remember it so a later ``wait_for_transfer(umid)`` refuses."""
        if result.proposal is None and result.hold is not None:
            self._remember_hold(result.umid, result.hold)
        return result

    @staticmethod
    def _build_tagged(**kwargs: Any) -> Dict[str, Any]:
        return build_membership_transfer(**kwargs)

    def _build_own_withdrawal(
        self, tx: Dict[str, Any], raw_amount: str, max_fee: Optional[str]
    ) -> Tuple[Optional[Dict[str, Any]], bool, Optional[tuple]]:
        """``_send_on_l1``'s member-paid withdrawal (W2) for the tenancy this
        identity's own record names: ``(built, remembered, own_docs)``, ``built``
        ``None`` to send the plain withdrawal (not a member the ledger counts, a
        remembered switch-off refusal for the same record - ``remembered`` -, or
        a tenancy whose config the builder cannot use: the ledger decides). The
        memory applies with a cap too (the capped form names no id either). The
        caller's own cap, below the quote or malformed, is refused: nothing
        signed."""
        own_docs = self._own_tenancy_docs(False, "withdrawal")
        if own_docs is _TAG_FREE_OFF_REMEMBERED:
            return None, True, None
        if own_docs is None:
            return None, False, None
        tenant_id, master, parent, own = own_docs
        try:
            built = build_member_withdrawal(
                tx=tx,
                from_identity=self.identity,
                amount=raw_amount,
                tenant_id=tenant_id,
                master=master,
                parent=parent,
                sender_state=own,
                max_fee=max_fee,
            )
        except VarnirError as error:
            if re.match(r"(amount must|max_tenant_fee must|This identity's tenancy now charges)", error.message or ""):
                raise
            return None, False, own_docs
        return built, False, own_docs

    def read_tag_free_fees_on(self, *, fresh: bool = False) -> bool:
        """Whether tag-free tenancy fees (``tenantFeeFromIdentity``) are on, as
        more than half of this network's ledger nodes serve
        Varnir.CryptoTransfer's contract data
        (:func:`varnir.tag_free_switch.read_tag_free_fees_on_from_nodes`).
        Cached a few minutes; never raises; anything it cannot read is False
        (OFF). ``fresh=True`` asks the nodes now (the last check before
        signing); it still fails closed. Reads only; signs nothing."""
        return read_tag_free_fees_on_from_nodes(
            self.config.ledger_nodes, self.config.contracts.get("cryptoTransfer", ""), fresh=fresh is True
        )

    def quote_tenant_fee(self, *, amount_raw: str) -> Optional[TenantFeeQuote]:
        """The tenancy fee a send of ``amount_raw`` (smallest unit of the asset
        sent) from this identity would carry, for the review a wallet shows
        before signing, or ``None`` when this identity sends as the hub (no
        membership record, a record without ``m``, revoked, a stopped or
        ``live`` tenancy: :func:`varnir.tenant_tag.identity_tenancy`, the rule
        :meth:`send` tags by). Priced with the functions the send is built with
        (:func:`varnir.tenant_tag.quote_member_fee`) from the master's current
        fee config: ``transfer`` for a send that settles on the ledger,
        ``withdrawal`` for an L1 withdrawal (W2). Pass the one shown to
        :meth:`send` as ``max_tenant_fee``, so a fee that rose in between is
        refused before signing. Reads only (this identity's stream, its tenancy
        and a sub-tenancy's parent, from the ledger nodes); signs nothing, so a
        read client may call it. ``TENANT_READ_FAILED`` when the tenancy cannot
        be read; ``VALIDATION`` for an amount that is not a whole-number string
        or a fee config the quote cannot use."""
        if not isinstance(amount_raw, str) or not re.fullmatch(r"[0-9]{1,40}", amount_raw):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "amount_raw must be a whole-number string in the smallest unit of the asset sent.",
            )
        own_docs = self._own_tenancy_docs(True, "send")
        if not isinstance(own_docs, tuple):
            return None
        tenant_id, master, parent, _own = own_docs
        try:
            return TenantFeeQuote(
                tenant_id=tenant_id,
                shard_id=shard_stream_id(tenant_id, shard_index_for(self.identity, master.get("feeConfig"))),
                transfer=quote_member_fee(master, parent, "transfer", amount_raw),
                withdrawal=quote_member_fee(master, parent, "withdrawal", amount_raw),
            )
        except (ValueError, TypeError) as exc:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, f"This identity's tenancy fee cannot be quoted: {exc}"
            ) from exc

    def _own_tenancy_docs(self, capped: bool = False, kind: str = "transfer") -> Optional[tuple]:
        """``(tenantId, master, parent, sender_state)`` when this identity's own
        record makes it a member of a live tenancy (identity_tenancy), else
        ``None`` (``_TAG_FREE_OFF_REMEMBERED`` when only because a switch-off
        refusal is remembered for this record). ``capped`` (a
        ``max_tenant_fee`` is given) skips that memory: the capped form names
        the tenancy id, which the ledger accepts with the switch off too. Own stream unreadable or absent: ``None`` (sent untagged; the
        ledger decides). The tenancy unreadable: ``TENANT_READ_FAILED``."""
        try:
            own, _ = self._read_agreed_streams([self.identity])[self.identity]
        except Exception:
            return None
        tenant_id = membership_tenancy_id(own)
        if tenant_id is None:
            return None
        # A switch-off refusal remembered for this same membership record:
        # send untagged without reading the tenancy (in memory, per client).
        tm_key = _tm_key(own)
        off = getattr(self, "_tag_free_off", None)
        if off is not None and not capped:
            if time.time() < off[0] and off[1] == tm_key:
                return _TAG_FREE_OFF_REMEMBERED
            self._tag_free_off = None

        def read_or_none(stream_id: str, what: str) -> Optional[Dict[str, Any]]:
            doc, why = self._read_agreed_streams([stream_id])[stream_id]
            if doc is not None:
                return doc
            if isinstance(why, str) and why.startswith("not found"):
                return None
            raise VarnirError(
                VarnirErrorCode.TENANT_READ_FAILED,
                f"Could not read {what} {stream_id} from the ledger nodes ({why}), so whether this "
                f"{kind} carries its tenancy fee is unknown. Nothing was signed. Retry shortly.",
            )

        master = read_or_none(tenant_id, "this identity's tenancy")
        parent_id = master.get("parentId") if isinstance(master, dict) else None
        parent = read_or_none(parent_id, "this identity's tenancy's parent") if isinstance(parent_id, str) and parent_id else None
        if identity_tenancy(self.identity, own, master, parent) is None:
            return None
        return (tenant_id, master, parent, own)

    def _transfer_tenant_tagged(
        self,
        *,
        tenant: Dict[str, str],
        own_docs: Optional[tuple] = None,
        retry_of: Optional[LedgerRejection] = None,
        max_tenant_fee: Optional[str] = None,
        ledger_code: str,
        token_key: str,
        raw_amount: str,
        to_identity: str,
        wallet: Optional[str],
        to_address: Optional[str],
        fixed_expire_at: Optional[int],
        ref: Optional[str],
        repeat: bool,
    ) -> SendResult:
        """The tenant-tagged path of :meth:`transfer_on_ledger`."""
        # A read client has no key: say so before spending a round of node reads.
        self._require_key("transfer_on_ledger")
        tenant_id = tenant.get("id") if isinstance(tenant, dict) else None
        if not isinstance(tenant_id, str) or not _IDENTITY_ID_RE.fullmatch(tenant_id):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "tenant.id must be the 64-character hex id of the tenant master this identity joined.",
            )
        if own_docs is not None:
            first = {tenant_id: (own_docs[1], ""), self.identity: (own_docs[3], "")}
        else:
            first = self._read_agreed_streams([tenant_id, self.identity])
        master, master_why = first[tenant_id]
        sender_state, sender_why = first[self.identity]
        # An empty read is "not found" OR nodes that did not agree: neither
        # proves "not a member".
        if master is None:
            raise VarnirError(
                VarnirErrorCode.TENANT_READ_FAILED,
                f"Could not read the tenant master {tenant_id} from the ledger nodes "
                f"({master_why}). Check the id, or retry.",
            )
        if sender_state is None:
            raise VarnirError(
                VarnirErrorCode.TENANT_READ_FAILED,
                f"Could not read this identity's own stream ({self.identity}) from the ledger "
                f"nodes ({sender_why}), so its membership is unknown. Retry shortly.",
            )
        parent_id = master.get("parentId")
        parent_id = parent_id if isinstance(parent_id, str) else None
        parent: Optional[Dict[str, Any]] = own_docs[2] if own_docs is not None else None
        # An empty parentId is never read (as in TS); the builder then refuses
        # it with NOT_FOUND ("parent master could not be read").
        if parent_id and own_docs is None:
            parent, parent_why = self._read_agreed_streams([parent_id])[parent_id]
            if parent is None:
                raise VarnirError(
                    VarnirErrorCode.TENANT_READ_FAILED,
                    f"Could not read the sub-tenant's parent master {parent_id} from the ledger "
                    f"nodes ({parent_why}). Retry shortly.",
                )
        owner_extra: Dict[str, Any] = {}
        if to_address is not None:
            owner_extra["toAddress"] = to_address
        if ref is not None:
            owner_extra["ref"] = ref
        if repeat:
            owner_extra["repeat"] = True
        def plain_tx() -> Dict[str, Any]:
            return transfer_on_ledger_tx(
                identity=self.identity,
                network=ledger_code,
                token=token_key,
                amount=raw_amount,
                to_identity=to_identity,
                contract=contract_ref(self.config.contracts["cryptoTransfer"]),
                namespace=self.config.namespace,
                wallet=wallet,
                to_address=to_address,
                fixed_expire_at=fixed_expire_at,
                ref=ref,
                repeat=repeat,
            )

        try:
            built = self._build_tagged(
                crypto_transfer_id=self.config.contracts["cryptoTransfer"],
            namespace=self.config.namespace,
            from_identity=self.identity,
            to_identity=to_identity,
            network=ledger_code,
            token=token_key,
            amount=raw_amount,
            tenant_id=tenant_id,
            master=master,
            parent=parent,
            sender_state=sender_state,
            expire=(
                int(fixed_expire_at)
                if fixed_expire_at is not None
                else int(time.time() * 1000) + LEDGER_TX_TTL_MS
            ),
            owner_extra=owner_extra,
            to_extra={"wallet": wallet} if wallet else None,
            )
        except VarnirError:
            # A tenancy the ledger counts this identity a member of but whose
            # config the builder cannot use is sent untagged (the ledger decides).
            if own_docs is None:
                raise
            if retry_of is not None:
                # The one tagged rebuild after a stale memory: no second send.
                raise retry_of from None
            self._assert_within_available(ledger_code, token_key, raw_amount, "transferOnLedger")
            return self._finish_ledger_transfer(self._read_send_response(self._submit(plain_tx(), sig_key=self.identity), "l2"))
        # The fee the user was shown is the most it may be.
        # A tag this SDK added on its own carries the caller's cap as maxFee
        # (optional, highly recommended; below the quote refused here), or with
        # no cap the tag-free form: no bound filled in, the ledger refuses a fee above 3% of the amount (fee_bound_shape). A named tenancy keeps the gateway shape.
        if own_docs is not None or max_tenant_fee is not None:
            built["tx"] = fee_bound_shape(built["tx"], built["quote"]["fee"], max_tenant_fee)
        # A tagged transfer also debits the tenant fee, in the same asset, so it
        # is checked against amount + fee.
        self._assert_within_available(
            ledger_code,
            token_key,
            str(int(raw_amount) + int(built["quote"]["fee"])),
            "transferOnLedger",
        )
        try:
            response = self._submit(built["tx"], sig_key=self.identity, entry_label=built["entryLabel"])
        except LedgerRejection as error:
            # A tag this SDK added on its own (own_docs), refused only because
            # tag-free fees are off: the same transfer untagged, once.
            if own_docs is None or error.after_transport_failure or not is_switch_off_tag_refusal(error.message):
                raise
            try:
                response = self._submit(plain_tx(), sig_key=self.identity)
            except LedgerRejection as second:
                if NAME_ITS_SHARD.search(second.message or ""):
                    raise error from None
                raise
            # The switch is off: skip self-tagging for a while (in memory only).
            self._tag_free_off = (time.time() + TAG_FREE_OFF_MEMORY_S, _tm_key(own_docs[3]))
            return self._finish_ledger_transfer(self._read_send_response(response, "l2"))
        result = self._finish_ledger_transfer(self._read_send_response(response, "l2"))
        return replace(result, tenant=TenantTransfer(shard_id=built["shardId"], quote=built["quote"]))

    def _read_agreed_streams(
        self,
        ids: List[str],
        *,
        quorum: Optional[int] = None,
        gateway_fallback: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Stream documents read straight from the ledger nodes with
        ``node_read_quorum`` agreeing: per id, ``(doc, why)`` where ``doc`` is the
        agreed document, or ``None`` with ``why`` (not found on a quorum, or no
        quorum). Only with ``node_read_gateway_fallback`` is a stream that reached
        no quorum read through the gateways instead.

        ``quorum`` and ``gateway_fallback`` override the client's settings for ONE call
        (the invoice pay-to address and amount reads: at least 2 agreeing nodes outside
        the testnet, and never the gateway fallback)."""
        need = self.node_read_quorum if quorum is None else quorum
        fallback = self.node_read_gateway_fallback if gateway_fallback is None else gateway_fallback
        reads = read_streams_from_nodes(self.config.ledger_nodes, ids, quorum=need)
        out: Dict[str, Any] = {}
        for stream_id in ids:
            r = reads[stream_id]
            if r.ok:
                out[stream_id] = (
                    r.doc,
                    "" if r.doc else f"not found on {need} agreeing nodes",
                )
            elif fallback:
                out[stream_id] = (
                    self._read_stream_doc(stream_id),
                    f"{r.reason}; the gateway fallback found nothing either",
                )
            else:
                out[stream_id] = (None, r.reason)
        return out

    #: Backoff, in seconds, between reads in :meth:`_read_created_stream`:
    #: six reads over ~7.75 s. A class attribute only so tests can shorten it;
    #: not public API.
    _created_stream_retry_delays: Sequence[float] = (0.25, 0.5, 1.0, 2.0, 4.0)

    def _read_send_response(self, response: Dict[str, Any], kind: str = "l2") -> SendResult:
        """What a send's transaction produced besides moving money: a treasury
        proposal (nothing moved) or a new-recipient hold (debited, not yet
        delivered). The two are exclusive - a proposal returns before the
        presign / credit step where a hold is decided.

        The hold is read from ``$responses`` first (no extra request). Otherwise
        each stream the transaction created is read ONCE and checked for both, so
        a send with no hold makes exactly the reads it made before the hold
        existed - one per created stream, stopping at a proposal. ``kind`` is
        ``"l1"`` for a withdrawal, ``"l2"`` for a ledger transfer.
        """
        umid = str(response.get("$umid") or "")
        from_responses = hold_from_responses(response.get("$responses"), kind)
        created = ((response.get("$streams") or {}).get("new")) or []
        hold = from_responses
        # EVERY created stream is read until visible, not just the first: reads
        # go to whichever gateway answers, so a failover between two reads can
        # land on a node that has not written this commit yet.
        for entry in created:
            stream_id = (entry or {}).get("id")
            if not stream_id:
                continue
            doc = self._read_created_stream(stream_id, umid)
            proposal = _proposal_from_doc(stream_id, doc)
            if proposal is not None:
                return SendResult(umid=umid, proposal=proposal)
            # The hold lives on the new `l1.presign` or `l2.hold` stream as a
            # `hold` block (Varnir.CryptoTransfer's holdBlock).
            if hold is None and doc.get("hold"):
                hold = parse_transfer_hold(doc["hold"], {"id": stream_id, "kind": kind})
        return SendResult(umid=umid, hold=hold)

    def _read_created_stream(self, stream_id: str, umid: str) -> Dict[str, Any]:
        """A stream the transaction just created, read until it is visible.

        Read-after-write: the gateway may read a node that has not yet written
        this commit (Activeledger v5's P2P commit replies before every peer has
        written). A not-found read used to mean "not a proposal", which
        reported a treasury-held send as an ordinary transfer. Every id in
        ``$streams.new`` exists once the commit has landed, so not-found here
        is lag: retry with backoff, and if it never appears, raise
        OUTCOME_UNKNOWN carrying the committed umid rather than guess. It is
        not a resend signal.
        """
        delays = type(self)._created_stream_retry_delays
        for attempt in range(len(delays) + 1):
            doc = self._read_stream_doc(stream_id)
            if doc is not None:
                return doc
            if attempt < len(delays):
                time.sleep(delays[attempt])
        raise VarnirError(
            VarnirErrorCode.OUTCOME_UNKNOWN,
            f"Transaction {umid} COMMITTED, but the stream it created ({stream_id}) could not be read back, "
            "so whether it was held for co-sign is unknown. Do NOT resend: check "
            f"get_transfer_proposal('{stream_id}') once the gateways catch up.",
            committed_umid=umid,
        )

    def _read_stream_doc_raw(self, stream_id: str) -> Optional[Dict[str, Any]]:
        """One stream's document off the gateways, or ``None`` for a
        not-found/error body. A gateway outage RAISES (``readStreamDoc`` in the
        reference); see :meth:`_read_stream_doc` for the forgiving read."""
        if ":volatile" in stream_id:
            # Refuse to even ASK for a volatile document: a bug that fed one of
            # these into a read would put a key share on the wire.
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{stream_id} is a volatile stream and must never be read",
            )
        doc = gateway_get(self.config.gateways, f"/console/stream/{quote(stream_id, safe='')}")
        if not isinstance(doc, dict) or doc.get("notFound") or doc.get("error"):
            return None
        return doc

    def _read_stream_doc(self, stream_id: str) -> Optional[Dict[str, Any]]:
        """One stream's document off the gateways, or ``None`` for a not-found/error
        body - and for a failed read."""
        try:
            return self._read_stream_doc_raw(stream_id)
        except (VarnirError, ValueError, RecursionError) as error:
            if isinstance(error, VarnirError) and error.code == VarnirErrorCode.VALIDATION:
                raise
            return None

    def get_transfer_proposal(self, stream_id: str) -> Optional[TransferProposal]:
        """Read a held proposal, or ``None`` if that stream is not one.

        The ordinary send path creates streams too, so "a stream was created"
        is not evidence of a hold - ``requiresTreasury`` is.
        """
        return _proposal_from_doc(stream_id, self._read_stream_doc(stream_id))

    @classmethod
    def onboard(
        cls,
        private_key: str,
        *,
        network: str = "testnet",
        config: Optional[NetworkConfig] = None,
    ) -> "VarnirClient":
        """Put a key on the ledger and return a client for the identity it made.

        Idempotent: the identity id is computable from the key alone, so a key
        that is already onboarded skips submitting anything at all.

        ``config`` targets a deployment that isn't one of the named networks -
        Varnir's local development network, or a private testnet with its own contract ids and
        gateways - the same override the constructor itself accepts. Anything
        the passed ``NetworkConfig`` leaves unset is on the caller, unlike the
        constructor's own ``network_config()`` fallback: build it with
        :func:`varnir.config.network_config` to inherit a named network's
        defaults and override just what differs.
        """
        public_key = public_key_for_private_key(private_key)
        identity = compute_identity(public_key)
        client = cls(
            identity=identity, network=network, config=config, private_key=private_key
        )

        if client.identity_exists():
            return client

        from .keys import key_type_of

        tx = onboard_tx(
            public_key,
            key_type_of(public_key),
            contract_ref(client.config.contracts["onboard"]),
            client.config.namespace,
        )
        # 'otk', not the identity: no identity exists yet to key the signature
        # by, and it matches the `$i` key the transaction set.
        try:
            client._submit(tx, sig_key="otk", self_sign=True)
        except VarnirError as error:
            if error.code == VarnirErrorCode.NODE_UNREACHABLE:
                # Onboarding the same key again returns the identity it already made.
                error.retryable = True
            # Onboarded between the check above and this submission ("Stream
            # Name Exists"): the id is the key's own, whichever transaction
            # made it.
            if error.code != VarnirErrorCode.ALREADY_SETTLED:
                raise
        return client

    def __repr__(self) -> str:
        return f"VarnirClient(identity={self.identity!r}, network={self.config.name!r})"
