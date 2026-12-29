"""Invoices, webhooks, deposits and receipts."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote

from ._api import json_body
from ._wallets import VarnirWallet, normalise_token_address
from .amounts import from_raw_amount, to_raw_amount
from .bitcoin import _base58check_decode
from .deposit_minimum import ledger_invoice_minimum_problem
from .errors import VarnirError, VarnirErrorCode, classify_rejection_message
from .invoices import (
    _js_truthy,
    _sha256_hex,
    invoice_index_key,
    invoice_token,
    INVOICE_DEFAULT_TTL_MS,
    invoice_cancel_tx,
    build_member_pay_invoice,
    invoice_quote,
    pay_invoice_approval_problem,
    pay_invoice_doc_problem,
    pay_invoice_funds_problem,
    pay_invoice_member_here_problem,
    pay_invoice_payer_tenancy,
    pay_invoice_tx,
    invoice_create_tx,
    invoice_id_of,
    invoice_terms_for,
    next_free_invoice_amount,
    open_invoices_of,
)
from .invoice_tenancy import invoice_creator_shard, invoice_tenancy_of, invoice_unpriceable
from .markets_access import membership_master_of
from .networks import chain_config, chain_from_ledger_code, registry_entry
from .tenant_tag import membership_problem, shard_index_for, shard_stream_id, signing_mode
from .keys import on_wire_public_key
from .signing import public_key_for_private_key
from .transactions import LEDGER_TX_TTL_MS
from .transport import gateway_get

__all__ = [
    "CreateInvoiceNewWallets",
    "VarnirInvoice",
    "VarnirInvoiceTenant",
    "VarnirInvoiceCancel",
    "VarnirInvoicePayment",
    "VarnirInvoiceRecord",
    "VarnirWebhookSettings",
    "VarnirDepositStatus",
    "CommerceMixin",
]


@dataclass(frozen=True)
class VarnirInvoiceTenant:
    """A tenancy (member-signed) invoice: the tenancy, the member's shard and the fee terms signed into it.

    ``fees`` is ``{"service": {bps, min, flat}, "deposit": {bps, min, flat} | None}``
    (:func:`varnir.invoices.invoice_terms_for`).
    """

    id: str
    shard_id: str
    fees: Dict[str, Any]


@dataclass(frozen=True)
class VarnirInvoice:
    """A freshly raised invoice.

    From :meth:`CommerceMixin.create_invoice` (an invoice on the ledger) every
    field is filled; from :meth:`CommerceMixin.create_scanner_invoice` only
    ``id``, ``path``, ``url`` and ``wallets``.
    """

    id: str
    path: str
    url: str
    #: The wallets created for this invoice, when it was raised with
    #: ``new_wallets`` - their ``address`` is what the payer pays into. For a
    #: ledger invoice, the one wallet it is paid to.
    wallets: Optional[List[VarnirWallet]] = None
    #: The address the payer pays into (the invoice's wallet).
    address: Optional[str] = None
    #: The chain alias (``"niles"``) the invoice is on.
    chain: Optional[str] = None
    #: ``"#native"`` or the token's address, as the ledger keys it.
    token: Optional[str] = None
    #: What the invoice asks, as a human decimal and in raw units. When the
    #: requested amount was already open on the wallet and ``on_amount_taken``
    #: allowed it, this is the NEXT FREE amount, not the one asked for:
    #: ``amount_adjusted`` says so, and the payer must pay exactly this.
    amount: Optional[str] = None
    raw_amount: Optional[str] = None
    amount_adjusted: bool = False
    #: The invoice's wallet stream id and expiry (ms since the epoch).
    wallet_id: Optional[str] = None
    expires_at: Optional[int] = None
    #: The ``create`` transaction that made it (the invoice id derives from it).
    umid: Optional[str] = None
    #: Whether the scanner holds the display copy (name, description,
    #: reference, webhook URL). ``False`` means the invoice EXISTS on the ledger
    #: and is payable, but the scanner would not take its display copy:
    #: ``registration_error`` says why; fix it and call
    #: :meth:`CommerceMixin.register_invoice` (never create the invoice again).
    registered: bool = True
    registration_error: Optional[str] = None
    #: A tenancy (member-signed) invoice: its tenancy, shard and fee terms. ``None`` for a hub invoice.
    tenant: Optional[VarnirInvoiceTenant] = None


@dataclass(frozen=True)
class VarnirInvoiceCancel:
    """A cancelled invoice: its id and the ``cancel`` transaction."""

    id: str
    umid: Optional[str]


@dataclass(frozen=True)
class VarnirInvoicePayment:
    """An invoice paid from a ledger balance (``payinvoice``), as ``pay_invoice`` reports it.

    ``held``: the new-recipient hold took the payment (debited, the invoice reserved; ``hold`` names it,
    ``cancel_held_transfer(hold.id)`` returns it). ``proposal``: the payment was over a co-sign or
    treasury threshold, nothing moved and a proposal awaits its confirmers: a :class:`TransferProposal`
    whose ``tenant_fee`` (M-B, a member's tagged payment with tag-free fees on) is the payer's tenancy
    fee the raise holds in escrow, and whose ``invoice`` is what it pays."""

    invoice_id: str
    umid: str
    held: bool = False
    hold: Optional[Any] = None
    proposal: Optional[Any] = None
    #: About the most the invoice's tenancy takes from the amount (``s``, the invoice's snapshot terms;
    #: ``"0"`` for a hub or malformed invoice). The ledger takes the lower of the snapshot and the
    #: tenancy's current rule, so usually less; it is fee-free when the creator has left or the tenancy
    #: is suspended. The merchant receives amount - s.
    service_fee: str = "0"
    #: The payer's own tenancy fee ``t``, debited on top of the amount (the tag's maxFee; ``"0"`` untagged).
    payer_fee: str = "0"
    #: The tenancy shards the payment writes: ``{"invoice": <creator's shard>, "payer": <the payer's own>}``.
    shard_ids: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class CreateInvoiceNewWallets:
    """Brand-new wallets for one invoice: one per chain listed.

    ``chains`` is e.g. ``["sep", "niles"]``; each gets a wallet nobody has paid
    into before. ``key_method`` is the kind of key they use, as in
    :meth:`create_wallet`.
    """

    chains: Sequence[str]
    key_method: str = "standard"


@dataclass(frozen=True)
class VarnirInvoiceRecord:
    """An invoice as the scanner stores it, with its paid state."""

    id: str
    name: Optional[str]
    amount: Optional[str]
    currency: Optional[str]
    paid: bool
    created_at: Optional[str]
    reference: Optional[str]


@dataclass(frozen=True)
class VarnirWebhookSettings:
    """This identity's webhook configuration.

    ``secret`` is generated once, the first time any callback URL is set for
    this identity, and then kept indefinitely: changing the URL later does NOT
    rotate it, so a receiver's verification code does not have to change every
    time the URL does.
    """

    callback_url: Optional[str]
    secret: Optional[str]


@dataclass(frozen=True)
class VarnirDepositStatus:
    """What is known about an L1 deposit.

    **``unknown`` is not proof the deposit never happened.** It means neither
    signal answered yes: Varnir has not credited it AND no configured pull
    provider could find it. A chain with no provider configured always lands
    here.
    """

    chain: str
    tx_hash: str
    status: str
    umid: Optional[str]
    user_stream: Optional[str]


def _truthy(value: Any) -> bool:
    """SQLite has no boolean, so this arrives as 0/1 from some routes."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return value in ("1", "true")


def _suspended_text(tenant_id: str) -> str:
    return (
        f"This identity's tenancy {tenant_id} is suspended, so a payment tagged with it is refused "
        "(revoked or suspended): leave the tenancy, or pay the invoice's address on L1. Nothing was signed."
    )


_HEX64 = re.compile(r"[0-9a-f]{64}")
#: A token given by address (hex, with or without 0x) rather than by symbol.
#: The testnet's Varnir.Invoices contract id: the one explicit signal that the single-node read
#: setting is the client's own choice (anything else needs two agreeing nodes unless
#: ``allow_single_node_invoice_reads`` is set).
TESTNET_INVOICES_CONTRACT = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e"

_TOKEN_ADDRESS = re.compile(r"(0x)?[0-9a-fA-F]{20,}|T[1-9A-HJ-NP-Za-km-z]{33}")
#: The scanner's refusals that only mean "not yet": it cannot see the new invoice
#: on its node, or the ledger could not be read just then.
_REGISTER_LAG = re.compile(
    r"may not have reached every node|could not be read just now|No such invoice on the ledger"
    # A just-claimed wallet is not in the scanner's wallet table yet, and the
    # creating transaction is not in its ledger read yet.
    r"|is not one of this identity's wallets here|created that stream is not on the ledger",
    re.IGNORECASE,
)


#: Varnir.Invoices' own refusals of THIS wallet (walletRefusal): another wallet
#: of the account may do.
_WALLET_REFUSAL = re.compile(
    r"Invoices - (the wallet (is not a deposit wallet|is a signing record|was replaced|cannot take an invoice)"
    r"|\$o\.wallet is not a wallet|Bitcoin invoices are not paid)"
)


#: How long after a token's ``$expire`` a transaction that a node accepted may still commit: the
#: node's contract run timeout (20 minutes) plus 5 minutes, as the ops notes say
#: (the servers' environment variables GAS_MOVE_UNCONFIRMED_SUBMIT_MS, the memory-tuning notes). Only
#: after this and a clock-skew margin does a miss mean "no OPEN invoice under this token" (the index cannot
#: show one since paid, cancelled or expired, so it is never "nothing was committed").
_LATE_COMMIT_WINDOW_MS = 25 * 60 * 1000
_CLOCK_SKEW_MARGIN_MS = 60 * 1000

#: An invoice amount has at most 30 digits (Varnir.Invoices INVOICE_AMOUNT): a next free amount past it
#: is refused here, before anything is signed, with no next amount.
_MAX_AMOUNT_DIGITS = 30


def _signed_note(ctx: Optional[Dict[str, Any]]) -> str:
    """What is true about this call's signatures so far: nothing signed, or every signed create refused."""
    if ctx is not None and ctx.get("signed_any"):
        return "Every create this call signed was refused, so nothing was committed."
    return "Nothing was signed."


def _next_amount_too_long(ctx: Optional[Dict[str, Any]] = None) -> VarnirError:
    return VarnirError(
        VarnirErrorCode.VALIDATION,
        "This amount is taken on the wallet and the next free amount would have more than 30 digits, "
        f"which no invoice may have. {_signed_note(ctx)} Use another amount or wallet.",
    )


#: The refusal kind (anchored); its number is never followed.
_AMOUNT_TAKEN_KIND = re.compile(r"Invoices - INVOICE_AMOUNT_TAKEN \d")
#: The most a followed next-free amount may lie above the asked one: the contract's open-entry bound
#: (INVOICE_LIMIT_OPEN_BOUND = 50), since the amounts taken above it are open entries of the wallet.
_NEXT_FREE_MAX_STEPS = 50

#: The longest a retry token may lie ahead (it is the transaction's own expiry).
_MAX_TOKEN_AHEAD_MS = 30 * 60 * 1000


def _no_usable_wallet(ctx: Optional[Dict[str, Any]] = None) -> VarnirError:
    """A token call never claims a wallet. Not an unknown outcome (a retry would loop for ever):
    the caller must claim one, or name the one the failed first call claimed (``error.wallet_id``)."""
    return VarnirError(
        VarnirErrorCode.VALIDATION,
        "no usable wallet: claim one with create_wallet() and pass wallet_id (a call with "
        "fixed_expire_at never claims a wallet, as the first call may have claimed one the wallet "
        f"list does not show yet: its failure carried it as error.wallet_id). {_signed_note(ctx)}",
    )


class _TryNextWallet(Exception):
    """A refusal another wallet of the account could avoid (full, tenancy-fee wallet)."""

    def __init__(self, error: VarnirError) -> None:
        super().__init__(error.message)
        self.error = error


def _replace_invoice(invoice: VarnirInvoice, **changes: Any) -> VarnirInvoice:
    from dataclasses import replace

    return replace(invoice, **changes)


#: The invoice route's refusal while a just-assigned wallet has not yet reached
#: Varnir's wallet index (it checks ownership there, fed asynchronously).
_WALLET_INDEX_LAG = re.compile(r"every wallet must belong to this identity", re.IGNORECASE)


class CommerceMixin:
    """The scanner-side surface: billing, callbacks and transaction lookups."""

    #: ``register_invoice``: how many times a registration refused only because
    #: the scanner's node has not seen the new invoice yet (or could not read the
    #: ledger just then) is retried, and the pause before each retry (seconds).
    #: Class attributes so a test can set the delay to 0.
    _invoice_register_retries: int = 8
    _invoice_register_retry_delay: float = 1.5

    #: ``create_invoice``: how many ``create`` transactions one call may sign for
    #: one wallet while it follows the ledger's next-free-amount answers.
    _invoice_create_attempts: int = 4

    def create_invoice(
        self,
        *,
        name: str,
        amount: str,
        chain: Optional[str] = None,
        wallet_id: Optional[str] = None,
        currency: str = "native",
        new_wallet: bool = False,
        key_method: str = "standard",
        expires_at: Optional[int] = None,
        expires_in: Optional[int] = None,
        on_amount_taken: str = "refuse",
        description: Optional[str] = None,
        reference: Optional[str] = None,
        callback_url: Optional[str] = None,
        fixed_expire_at: Optional[int] = None,
        wallet_ids: Optional[Any] = None,
        new_wallets: Optional[Any] = None,
    ) -> VarnirInvoice:
        """Create an invoice ON THE LEDGER (``Varnir.Invoices`` ``create``).

        This identity builds and signs the ``create`` locally with its own owner
        key and sends it to the ledger nodes; the ledger decides, and from then
        on the ledger alone decides which payment pays it. Then it registers the
        display copy with the scanner (:meth:`register_invoice`). The scanner
        holds no key and creates nothing.

        **What the ledger holds** is only the wallet, ``network``, ``token``,
        ``amount`` and the expiry. ``name``, ``description``, ``reference`` and
        ``callback_url`` (the webhook) are the scanner's display copy and stay
        there. ``name`` is required for that copy.

        ``amount`` is a human decimal (``"25.50"``), scaled to raw units at the
        token's decimals. ``currency`` is ``"native"``, a token address from the
        registry, or its symbol (``"USDT"``, which must be unambiguous on the
        chain).

        **Wallet.** One invoice is paid to ONE wallet, on one chain, in one
        asset. By default this reuses a wallet the account already owns on
        ``chain`` (the same address carries invoice after invoice): the first
        one that is not full, and only if there is none, or all are full, is one
        claimed (as :meth:`create_wallet`). ``wallet_id`` names a wallet
        yourself (``chain`` is then read from it). ``new_wallet=True`` always
        claims a fresh address; it counts towards the plan's wallet allowance.

        **Same amount twice.** The ledger refuses a second open invoice for the
        same amount and asset on a wallet and names the next free amount. By
        default (``on_amount_taken="refuse"``, decision 2026-11-25 #4: declined,
        never adjusted) this raises and the error's ``next_free_amount`` is the
        free one. ``"next_free"`` is an explicit opt-in: it uses that amount and
        :attr:`VarnirInvoice.amount_adjusted` says so, so the payer must pay the
        returned ``amount``, not the one asked for.

        **Expiry.** ``expires_at`` (ms since the epoch) or ``expires_in``
        (seconds from now), at most 30 days on the ledger's own clock; the
        default leaves a margin under that.

        **Deposit minimum.** An invoice is paid by ONE deposit of the exact
        amount, and a deposit below its asset's minimum is never credited, so an
        amount below it is refused with ``VALIDATION`` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first)
        (the published defaults: a native coin's per-network
        figure; dollar stablecoins by symbol, one whole unit; any other token and
        Bitcoin are not gated).

        **Tenancy members.** An identity whose tenancy allows member-signed
        invoices (``invoiceFee.memberSigned: true``, membership signing) gets a
        tenancy invoice: its fee terms that apply now (``tenant`` on the result),
        its shard named as ``$o.tenant``, ``$r.tenant``, signed by this identity
        alone; the ledger checks the terms and the membership again. Any other
        member is ``VALIDATION`` (the tenancy does not allow member-signed
        invoices; every invoice is member-signed, there is no gateway path), a revoked membership ``TENANT_NOT_MEMBER`` (there is no
        membership lease), all before anything is signed. The
        ledger's own refusal is ``CONTRACT_REJECTED`` for anything else
        (``INVOICE_WALLET_FULL``, a wallet that cannot take invoices...).

        **Retrying after a lost reply.** ``fixed_expire_at`` (ms, a few minutes
        ahead) is the RETRY TOKEN, and it IS the expiry: with it ``expires_at`` is
        refused and the invoice's expiry is derived from it, so only calls with the
        same token are the same logical request. If a call fails with
        ``NODE_UNREACHABLE`` or ``OUTCOME_UNKNOWN`` the create MAY have committed:
        call again with the SAME arguments and mode (the same ``chain`` or ``wallet_id``;
        ``new_wallet=True`` is refused with a token) and the SAME token. Before
        signing anything the SDK then scans ALL open entries of every candidate
        wallet for this network and asset, one wallet at a time, for this
        account's own open invoice with that expiry, whatever amount it was signed
        at, and returns (and registers) it instead of creating another. A call
        with a token NEVER claims a wallet (the first call may have claimed one the
        wallet list does not show yet): with no usable wallet it raises
        ``VALIDATION`` ("claim one with create_wallet() and pass wallet_id"); pass ``wallet_id`` (a failure after a claim carries
        it as ``error.wallet_id``). An unreadable wallet or invoice is
        ``OUTCOME_UNKNOWN``, never "not ours". When the scan misses and the
        ledger refuses the rebuilt identical create as ``Transaction Exists``, the
        invoice is read by the entry's umid (both build rules, from the bytes
        sent): ours and open is returned; ours and since paid, cancelled or
        expired is ``ALREADY_SETTLED`` with ``error.invoice_id`` (a new invoice
        needs a new token); anything else ``OUTCOME_UNKNOWN``. A retry with the same token makes no second invoice when the rebuilt create is identical (same token, wallet and amount; classical keys at any build, every key at Activeledger build 51103 or more); below 51103 with a post-quantum key, or when the retry picks another wallet or amount, a second invoice is possible. Without a token there is no lookup: two calls are two
        invoices (or a clash), and a refusal after a node that timed out is
        ``OUTCOME_UNKNOWN`` (also when every node failed on the submit: a node may have
        committed it, so never "call again" without the token, which in ``next_free``
        mode would create a second invoice at the next amount). A call that may need a
        retry should pass ``fixed_expire_at`` from the start.

        **Token registry.** A token's address and decimals are signed into the invoice, so they
        are read from the token registry stream on the ledger nodes (the agreed invoice read,
        never a gateway). An unreadable registry is a retryable ``NODE_UNREACHABLE`` with
        nothing signed (one the nodes agree is absent is ``VALIDATION``); a disabled token, an ambiguous symbol or a token without valid decimals
        is ``VALIDATION``. **Node reads.** Invoice reads need 2 agreeing nodes unless the
        configured ``invoices`` contract is the testnet's id or the client was built with
        ``allow_single_node_invoice_reads=True``; fewer configured ledger nodes than that is
        ``VALIDATION`` up front.

        **The token must be unique per logical request** (a bare timestamp is not:
        add random milliseconds). Two different requests that share a token would
        be taken for each other: a hit at another amount than asked (lower, or any
        different in ``refuse`` mode) is refused with ``VALIDATION``, but one at an
        equal or higher amount in ``next_free`` mode cannot be told from an
        adjustment, and the display copy of the invoice found is registered again
        (last write wins). A retry with a different ``wallet_id``, ``expires_in``,
        mode or amount is a NEW request. **A node that timed out can still commit
        the first transaction until 25 minutes after the token**, so the fully safe
        recipe is: wait until ``fixed_expire_at`` has passed by 25 minutes (a node's
        contract run timeout plus 5 minutes; plus a minute for clock skew), then
        call with the same token. A token in the past runs the lookup ONLY
        (nothing is ever signed) and returns the invoice found; a miss is
        ``OUTCOME_UNKNOWN`` naming the time to wait until, and only after that
        time ``NOT_FOUND``, which means only that no OPEN invoice exists under the token (it may
        have been created and since paid, cancelled or expired, which the open-invoice index
        cannot show): check ``list_invoices()`` before creating another with a new token.

        Only the identity's own owner key (stake 100) may create an invoice on
        the ledger: a scoped ``offledger`` key with ``invoices:create`` cannot.
        """
        contract = self._invoices_contract()
        self._require_invoice_quorum("create_invoice")
        if wallet_ids is not None or new_wallets is not None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "create_invoice now creates the invoice on the ledger, for one wallet in one asset "
                "(chain=..., wallet_id=..., new_wallet=...). The old wallet_ids / new_wallets form "
                "is create_scanner_invoice.",
            )
        if not isinstance(name, str) or not name.strip():
            raise VarnirError(VarnirErrorCode.VALIDATION, "create_invoice: a name is required.")
        if on_amount_taken not in ("next_free", "refuse"):
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "on_amount_taken must be 'next_free' or 'refuse'."
            )
        if wallet_id is not None and new_wallet:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "Give either wallet_id or new_wallet, not both."
            )
        if new_wallet and fixed_expire_at is not None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "A retry (fixed_expire_at) must name the wallet the first call used: pass wallet_id, "
                "not new_wallet=True (a new call would claim another wallet).",
            )
        if wallet_id is None and chain is None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "create_invoice: give a chain, or the wallet_id to pay into."
            )
        now = int(time.time() * 1000)
        if fixed_expire_at is not None:
            if expires_at is not None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "fixed_expire_at (the retry token) already fixes the invoice's expiry: give "
                    "expires_in, or nothing, with it, not expires_at.",
                )
            if isinstance(fixed_expire_at, bool) or not isinstance(fixed_expire_at, int):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION, "fixed_expire_at must be a time in ms."
                )
            if fixed_expire_at > now + _MAX_TOKEN_AHEAD_MS:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "fixed_expire_at is the transaction's expiry and the default invoice expiry derives "
                    "from it: a few minutes ahead, at most 30 minutes (the ledger allows an invoice "
                    "30 days by default).",
                )
        #: A token already in the past is LOOKUP ONLY: nothing is signed, and a miss only means
        #: "no OPEN invoice under this token" (never "nothing was committed").
        lookup_only = fixed_expire_at is not None and fixed_expire_at <= now
        base = now if fixed_expire_at is None else int(fixed_expire_at) - LEDGER_TX_TTL_MS
        expires = self._invoice_expiry(now, base, expires_at, expires_in, allow_past=lookup_only)

        explicit: Optional[Dict[str, Any]] = None
        if wallet_id is not None:
            explicit = self._invoice_wallet_from_ledger(wallet_id, fixed_expire_at is not None)
            chain_alias = chain_from_ledger_code(str(explicit["network"]))
            if chain_alias is None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"wallet {wallet_id} is on {explicit['network']!r}, a network this build does not know.",
                )
            if chain is not None and chain_config(chain).alias != chain_alias:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"wallet {wallet_id} is on {chain_alias}, not {chain_config(chain).alias}.",
                )
            chain = chain_alias
        cfg = chain_config(chain)
        token_key, decimals, symbol = self._invoice_asset(cfg, currency)
        try:
            asked_raw = to_raw_amount(amount, decimals)
        except (ValueError, TypeError) as error:
            raise VarnirError(VarnirErrorCode.VALIDATION, f"create_invoice: {error}") from error
        if not re.fullmatch(r"[1-9][0-9]{0,29}", asked_raw):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "create_invoice: the amount must be at least one smallest unit and fit 30 digits.",
            )
        minimum_problem = ledger_invoice_minimum_problem(
            cfg.ledger_code, cfg.label, token_key, symbol, decimals, asked_raw
        )
        if minimum_problem is not None:
            raise VarnirError(VarnirErrorCode.VALIDATION, minimum_problem)
        #: ``signed_any``: whether this call has signed a create yet ("nothing was signed" is
        #: true only while it has not). ``tenancy``: the member-signed tenancy, or ``None``.
        ctx: Dict[str, Any] = {"signed_any": False, "tenancy": None}

        def resolve_tenancy() -> None:
            # A tenancy member's invoice carries the tenancy's fees. Read just before signing:
            # without a token now (before a wallet is claimed); with a token only after the
            # retry scan missed, so a first call's invoice is found whatever the tenancy's rule
            # says now (nothing is signed on the lookup-only path).
            ctx["tenancy"] = self._member_tenancy(
                cfg,
                token_key,
                int(fixed_expire_at)
                if fixed_expire_at is not None
                else int(time.time() * 1000) + LEDGER_TX_TTL_MS,
            )

        if fixed_expire_at is None:
            resolve_tenancy()

        # Wallets to try, in order: the named one, or the account's own on this
        # chain, or (none usable) one claimed. Reading the wallet is what lets
        # the amount be clash-free before anything is signed; the ledger
        # re-checks it all.
        claimed_ids: List[str] = []

        def claim_wallet() -> VarnirWallet:
            claimed_wallet = self.create_wallet(chain, key_method=key_method)
            claimed_ids.append(claimed_wallet.id)
            return claimed_wallet

        try:
            claimed = False
            if explicit is not None:
                queue = [explicit]
            elif new_wallet:
                queue = [self._invoice_wallet_view(claim_wallet(), cfg, True)]
                claimed = True
            else:
                # Listed only: each wallet's ledger state is read when it is tried.
                queue = [
                    w
                    for w in self.list_wallets()
                    if w.chain == cfg.alias and w.key_method == key_method
                ]
                if not queue and fixed_expire_at is not None:
                    raise _no_usable_wallet()
            views: Dict[str, Dict[str, Any]] = {}

            def view_of(candidate: Any) -> Dict[str, Any]:
                if isinstance(candidate, VarnirWallet):
                    if candidate.id not in views:
                        views[candidate.id] = self._invoice_wallet_view(candidate, cfg)
                    return views[candidate.id]
                return candidate

            if fixed_expire_at is not None:
                # A retry (fixed_expire_at is the retry token): before anything is
                # signed, look for this call's own earlier create on EVERY candidate
                # wallet, lazily, stopping at the first hit.
                reused: Optional[str] = None
                for candidate in queue:
                    candidate = view_of(candidate)
                    if candidate.get("problem") and isinstance(candidate.get("state"), dict):
                        continue  # a wallet the ledger does not bind to this identity holds none of ours
                    if not isinstance(candidate.get("state"), dict):
                        raise VarnirError(
                            VarnirErrorCode.OUTCOME_UNKNOWN,
                            f"A retry could not read wallet {candidate['id']} to see whether the first "
                            "call's invoice exists. Nothing was signed; try again.",
                        )
                    hit, clash = self._prior_invoice(
                        candidate["state"], candidate["id"], cfg, token_key, expires, asked_raw,
                        on_amount_taken, True,
                    )
                    if clash is not None and reused is None:
                        reused = clash
                    if hit is not None:
                        return self._finish_invoice(
                            invoice_id=hit[0], umid=hit[1], wallet=candidate, cfg=cfg, token_key=token_key,
                            decimals=decimals, amount_raw=hit[2], adjusted=hit[2] != asked_raw,
                            expires=expires, name=name, description=description, reference=reference,
                            callback_url=callback_url,
                        )
                if reused is not None:
                    # Nothing acceptable on ANY wallet, and an invoice of this identity with this
                    # token's expiry at an amount that cannot be this request's: the token is
                    # another request's. Pre-sign only, so nothing was signed.
                    raise VarnirError(
                        VarnirErrorCode.VALIDATION,
                        f"This fixed_expire_at is already used by another invoice request ({reused}, "
                        f"not {asked_raw}). A retry token must be unique per logical request: use a "
                        "new one (add random milliseconds, never a bare timestamp). Nothing was signed.",
                    )
            if lookup_only:
                safe_at = int(fixed_expire_at) + _LATE_COMMIT_WINDOW_MS + _CLOCK_SKEW_MARGIN_MS
                if int(time.time() * 1000) >= safe_at:
                    raise VarnirError(
                        VarnirErrorCode.NOT_FOUND,
                        "No OPEN invoice exists under this retry token. The invoice may never have been "
                        "created, or it may have been created and since paid, cancelled or expired, which "
                        "the open-invoice index cannot show. Check list_invoices (and your payments) before "
                        "creating another with a new fixed_expire_at. Nothing was signed.",
                    )
                raise VarnirError(
                    VarnirErrorCode.OUTCOME_UNKNOWN,
                    "No open invoice was found under this retry token yet, but it passed less than 25 "
                    "minutes ago and a node that timed out may still commit it, so the create may or may "
                    "not exist. Nothing was signed. Look again with the same fixed_expire_at after "
                    f"{safe_at} (ms since the epoch), then check list_invoices before creating another.",
                )
            if fixed_expire_at is not None:
                resolve_tenancy()
            last: Optional[VarnirError] = None
            any_unreadable = False
            while True:
                for candidate in queue:
                    candidate = view_of(candidate)
                    if candidate.get("unreadable"):
                        any_unreadable = True
                    state = candidate.get("state")
                    tenancy = ctx["tenancy"]
                    problem = candidate.get("problem") or self._invoice_wallet_problem(
                        state, tenancy["id"] if tenancy else None
                    )
                    if problem is not None:
                        last = VarnirError(
                            VarnirErrorCode.CONTRACT_REJECTED,
                            f"wallet {candidate['id']} cannot take an invoice: {problem}",
                        )
                        continue
                    try:
                        return self._create_invoice_on(
                            ctx=ctx,
                            contract=contract,
                            wallet=candidate,
                            cfg=cfg,
                            token_key=token_key,
                            decimals=decimals,
                            asked_raw=asked_raw,
                            expires=expires,
                            on_amount_taken=on_amount_taken,
                            fixed_expire_at=fixed_expire_at,
                            name=name,
                            description=description,
                            reference=reference,
                            callback_url=callback_url,
                        )
                    except _TryNextWallet as skip:
                        last = skip.error
                if explicit is not None or claimed:
                    raise last or VarnirError(
                        VarnirErrorCode.CONTRACT_REJECTED, "no wallet could take the invoice."
                    )
                if any_unreadable:
                    # A transient read outage is not "unusable": claiming now would burn the plan's
                    # wallet allowance. Claim only when every candidate was read and found unusable.
                    raise VarnirError(
                        VarnirErrorCode.NODE_UNREACHABLE,
                        "A wallet of this account could not be read from the ledger nodes, so no wallet "
                        f"was claimed. {_signed_note(ctx)} Try again.",
                    )
                if fixed_expire_at is not None:
                    # A retry never claims: the first call may have claimed a wallet the
                    # (asynchronous) wallet list does not show yet.
                    raise _no_usable_wallet(ctx)
                # Every wallet of the account on this chain is full or unusable: one
                # fresh address, then it is a wallet like the others.
                queue = [self._invoice_wallet_view(claim_wallet(), cfg, True, ctx)]
                claimed = True
        except VarnirError as error:
            if fixed_expire_at is not None and error.code == VarnirErrorCode.NODE_UNREACHABLE:
                # The retry token makes the same call safe to repeat: it finds the first
                # call's invoice, and never claims again.
                error.retryable = True
            if claimed_ids:
                # This call claimed a wallet: say which, so the caller can look at it
                # (and pass it as wallet_id). The same call again would claim another.
                if error.wallet_id is None:
                    error.wallet_id = claimed_ids[-1]
                error.retryable = False
            raise

    def _create_invoice_on(
        self,
        *,
        ctx: Dict[str, Any],
        contract: str,
        wallet: Dict[str, Any],
        cfg: Any,
        token_key: str,
        decimals: int,
        asked_raw: str,
        expires: int,
        on_amount_taken: str,
        fixed_expire_at: Optional[int],
        name: str,
        description: Optional[str],
        reference: Optional[str],
        callback_url: Optional[str],
    ) -> VarnirInvoice:
        """Sign and send the ``create`` for one wallet, following the ledger's
        next-free-amount answers. Raises :class:`_TryNextWallet` for a refusal
        another wallet of the account could avoid."""
        state = wallet.get("state")
        amount_raw = asked_raw
        adjusted = False

        def finish(invoice_id: str, umid: Optional[str], raw: str, adj: bool) -> VarnirInvoice:
            return self._finish_invoice(
                invoice_id=invoice_id, umid=umid, wallet=wallet, cfg=cfg, token_key=token_key,
                decimals=decimals, amount_raw=raw, adjusted=adj, expires=expires, name=name,
                description=description, reference=reference, callback_url=callback_url,
                tenancy=ctx["tenancy"],
            )

        def unknown(message: str, error: Optional[BaseException] = None) -> VarnirError:
            if fixed_expire_at is None:
                advice = (
                    "This call had no fixed_expire_at, so it cannot be retried by lookup: check "
                    "list_invoices() and this wallet's open invoices for one at this amount before "
                    "creating another. (A call that may need a retry should pass fixed_expire_at "
                    "from the start.) "
                )
            else:
                advice = (
                    "Call create_invoice again with the same arguments and the same fixed_expire_at "
                    "to find it. "
                )
            return VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "An invoice create may have committed. Nothing was signed again. Do not create it "
                "again. " + advice + message,
                cause=error,
            )

        def lookup_fresh(error: BaseException) -> Optional[Any]:
            """Our own earlier create on this wallet, from a FRESH read (``None`` if absent);
            raises OUTCOME_UNKNOWN when it cannot be read."""
            fresh, _ = self._invoice_read([wallet["id"]])[wallet["id"]]
            if not isinstance(fresh, dict):
                raise unknown("The wallet could not be read to check.", error) from error
            # After a submit: a mismatching entry is simply not ours, and nothing is
            # claimed about what was signed (the caller raises OUTCOME_UNKNOWN on a miss).
            return self._prior_invoice(
                fresh, wallet["id"], cfg, token_key, expires, asked_raw, on_amount_taken, False
            )[0]

        for _ in range(self._invoice_create_attempts):
            free = (
                next_free_invoice_amount(
                    state, cfg.ledger_code, token_key, amount_raw, int(time.time() * 1000)
                )
                if state is not None
                else None
            )
            if free is not None:
                if len(free) > _MAX_AMOUNT_DIGITS:
                    raise _next_amount_too_long(ctx)
                if on_amount_taken != "next_free":
                    raise self._amount_taken_error(amount_raw, free)
                amount_raw, adjusted = free, True
            tenancy = ctx["tenancy"]
            tx = invoice_create_tx(
                contract=contract,
                creator=self.identity,
                wallet=wallet["id"],
                network=cfg.ledger_code,
                token=token_key,
                amount=amount_raw,
                expires=expires,
                namespace=self.config.namespace,
                fixed_expire_at=fixed_expire_at,
                tenant=(
                    {
                        "id": tenancy["id"], "version": tenancy["version"], "shardId": tenancy["shardId"],
                        "fees": tenancy["fees"], "memberSigned": True,
                    }
                    if tenancy
                    else None
                ),
            )
            if tenancy:
                # The master is read with it, so a shard copy that has lapsed never holds the
                # invoice back (as the gateway does).
                tx["$r"] = {"tenant": tenancy["id"]}
            sent: Dict[str, str] = {}

            def on_signed(message: str, body: str) -> None:
                ctx["signed_any"] = True
                sent["tx"], sent["entry"] = message, body

            try:
                response = self._submit(
                    tx,
                    sig_key=self.identity,
                    entry_label=tenancy["id"] if tenancy else None,
                    on_signed=on_signed,
                )
            except VarnirError as error:
                message = error.message or ""
                if getattr(error, "after_transport_failure", False):
                    # ANY refusal after a node failed to answer: that node may have
                    # committed this create, and the refusal may be caused by it.
                    if fixed_expire_at is not None:
                        hit = lookup_fresh(error)
                        if hit is not None:
                            return finish(hit[0], hit[1], hit[2], hit[2] != asked_raw)
                        if "Transaction Exists" in message and sent:
                            # These exact bytes are on the ledger: their umid names the invoice
                            # (open, or settled since).
                            return self._invoice_of_entry(sent, wallet["id"], asked_raw, error, unknown, finish)
                    raise unknown("The ledger said: " + message, error) from error
                if "Transaction Exists" in message:
                    # A clean "already on the ledger": these exact bytes (a rebuilt identical create)
                    # were committed before, by the first call of this token. Never a plain refusal:
                    # with the token, find that invoice; without it, nothing can be matched.
                    if fixed_expire_at is None or not sent:
                        raise unknown("The ledger said: " + message, error) from error
                    hit = lookup_fresh(error)
                    if hit is not None:
                        return finish(hit[0], hit[1], hit[2], hit[2] != asked_raw)
                    return self._invoice_of_entry(sent, wallet["id"], asked_raw, error, unknown, finish)
                # The REFUSAL KIND is read from the message (anchored); the number in it is
                # never trusted: a single node named it. The free amount is recomputed
                # locally from an agreed (quorum) read of the wallet.
                taken = _AMOUNT_TAKEN_KIND.search(message) is not None
                if taken and fixed_expire_at is not None:
                    # A clean clash on a retry may be our own lost commit: check, with
                    # a fresh read, before following it.
                    hit = lookup_fresh(error)
                    if hit is not None:
                        return finish(hit[0], hit[1], hit[2], hit[2] != asked_raw)
                if taken:
                    free = self._local_next_free(
                        wallet["id"], cfg, token_key, amount_raw, asked_raw, error, ctx
                    )
                    if on_amount_taken != "next_free":
                        raise self._amount_taken_error(amount_raw, free) from error
                    amount_raw, adjusted, state = free, True, None
                    continue
                if (
                    "INVOICE_WALLET_FULL" in message
                    or "carries its tenancy's deposit fee" in message
                    or _WALLET_REFUSAL.search(message)
                ):
                    raise _TryNextWallet(error) from error
                if (
                    "this tenancy approves each invoice" in message
                    or "needs a live tenancy key's signature" in message
                ):
                    raise VarnirError(
                        VarnirErrorCode.CONTRACT_REJECTED,
                        "This identity belongs to a tenancy that does not allow member-signed invoices, "
                        "so the ledger refused the invoice: ask the tenancy to allow member-signed "
                        "invoices. The ledger said: " + message,
                        cause=error,
                    ) from error
                if "belongs to a tenancy" in message:
                    # The ledger read a membership this client did not: nothing about the tenancy's rule.
                    raise VarnirError(
                        VarnirErrorCode.CONTRACT_REJECTED,
                        "The ledger counts this identity as a tenancy member, so it refused the invoice: "
                        "try again. The ledger said: " + message,
                        cause=error,
                    ) from error
                if "own owner key" in message:
                    raise VarnirError(VarnirErrorCode.NOT_OWNER, message, cause=error) from error
                if fixed_expire_at is None and error.code == VarnirErrorCode.NODE_UNREACHABLE:
                    # Every node failed on submit and there is no retry token: the create MAY
                    # have landed on one of them, and "call again" in next_free mode would
                    # create a duplicate at the next amount.
                    raise unknown("Every ledger node failed to answer the submit: " + message, error) from error
                raise
            umid = (response or {}).get("$umid") if isinstance(response, dict) else None
            if not umid:
                raise VarnirError(
                    VarnirErrorCode.OUTCOME_UNKNOWN,
                    "The ledger accepted the invoice create but returned no transaction id to "
                    "track it by. It may exist: look at the wallet's open invoices before trying again.",
                )
            return finish(invoice_id_of(str(umid)), str(umid), amount_raw, adjusted)
        raise VarnirError(
            VarnirErrorCode.CONTRACT_REJECTED,
            f"the amount was still taken after {self._invoice_create_attempts} tries: "
            "another invoice keeps filling the free amounts on this wallet.",
        )

    def _invoice_of_entry(
        self, sent: Dict[str, str], wallet_id: str, asked_raw: str, error: VarnirError, unknown: Any,
        finish: Any,
    ) -> VarnirInvoice:
        """The invoice a "Transaction Exists" create made: the entry's two umids (either build
        rule, from the exact bytes sent), each invoice stream read with the agreed read. Ours and
        open: returned (and registered). Ours and paid, cancelled or expired: ``ALREADY_SETTLED``
        with its id (``error.invoice_id``; a new invoice needs a new ``fixed_expire_at``).
        Anything else (absent, unreadable, not ours): ``OUTCOME_UNKNOWN``."""
        umids = [_sha256_hex(sent["tx"]), _sha256_hex(sent["entry"])]
        ids = [invoice_id_of(u) for u in umids]
        reads = self._invoice_read(ids)
        for umid, iid in zip(umids, ids):
            doc, _ = reads[iid]
            if (
                not isinstance(doc, dict)
                or doc.get("kind") != "varnir.invoice"
                or doc.get("creator") != self.identity
                or doc.get("wallet") != wallet_id
            ):
                continue
            amount = doc.get("amount")
            if doc.get("state") == "open" and isinstance(amount, str) and re.fullmatch(r"[0-9]{1,40}", amount):
                return finish(iid, umid, amount, amount != asked_raw)
            if doc.get("state") in ("paid", "cancelled", "expired"):
                settled = VarnirError(
                    VarnirErrorCode.ALREADY_SETTLED,
                    f"This fixed_expire_at already made invoice {iid}, which is {doc.get('state')} now. The "
                    "ledger refused the identical create again (Transaction Exists), so nothing new was "
                    "committed. A new invoice for a new order needs a new fixed_expire_at.",
                    cause=error,
                )
                settled.invoice_id = iid
                raise settled from error
        raise unknown(
            "The ledger said the create exists (" + (error.message or "") + "), but its invoice could "
            "not be read as this call's.",
            error,
        ) from error

    def _prior_invoice(
        self, state: Any, wallet_id: str, cfg: Any, token_key: str, expires: int,
        asked_raw: str, on_amount_taken: str, pre_sign: bool,
    ):
        """``(hit, conflict)``. ``hit`` is ``(invoice id, umid, raw amount)`` of an invoice THIS identity
        made on this wallet for this network and token with exactly this ``expires`` and an acceptable
        amount, or ``None``; every candidate entry is checked, and an entry whose amount cannot be this
        request's is skipped as not ours. ``conflict`` describes the first such entry (or ``None``), for
        the caller to report as token reuse only when nothing acceptable was found anywhere.

        ONE rule, no amount in it: every open entry of the wallet for this network and token whose
        index ``expires`` equals the token-derived expiry is read, and matches on kind ``varnir.invoice``,
        state ``open``, creator, wallet, network, token and expiry. (The amount may have been adjusted by
        the first call, and its neighbours freed or taken since.) An entry that cannot be read is an
        unknown outcome, never "not ours". Only a RETRY (``fixed_expire_at``) may call this: matching
        across unrelated calls would hand one caller another's invoice."""
        now = int(time.time() * 1000)
        prefix = invoice_index_key(cfg.ledger_code, token_key, "")
        conflict: Optional[str] = None
        for entry in open_invoices_of(state, now):
            if not entry["key"].startswith(prefix) or entry["expires"] != expires:
                continue
            doc, why = self._invoice_read([entry["invoiceId"]])[entry["invoiceId"]]
            if not isinstance(doc, dict):
                raise VarnirError(
                    VarnirErrorCode.OUTCOME_UNKNOWN,
                    f"Invoice {entry['invoiceId']} on the wallet could not be read ({why or 'not found'}), "
                    "so whether it is this call's own earlier invoice is unknown."
                    + (" Nothing was signed." if pre_sign else " Do not create it again."),
                )
            if (
                doc.get("kind") == "varnir.invoice"
                and doc.get("state") == "open"
                and doc.get("creator") == self.identity
                and doc.get("wallet") == wallet_id
                and doc.get("network") == cfg.ledger_code
                and doc.get("token") == invoice_token(token_key)
                and doc.get("expires") == expires
                and isinstance(doc.get("amount"), str)
            ):
                # An adjustment only ever goes UP (next_free) and never happens in refuse
                # mode: a lower or different amount is another request that reused the token.
                got, asked = int(doc["amount"]), int(asked_raw)
                if got != asked and not (on_amount_taken == "next_free" and got > asked):
                    if conflict is None:
                        conflict = f"invoice {entry['invoiceId']}, amount {doc['amount']}"
                    continue
                umid = doc.get("umid")
                return (entry["invoiceId"], umid if isinstance(umid, str) else None, doc["amount"]), conflict
        return None, conflict

    def _finish_invoice(
        self, *, invoice_id: str, umid: Optional[str], wallet: Dict[str, Any], cfg: Any,
        token_key: str, decimals: int, amount_raw: str, adjusted: bool, expires: int, name: str,
        description: Optional[str], reference: Optional[str], callback_url: Optional[str],
        tenancy: Optional[Dict[str, Any]] = None,
    ) -> VarnirInvoice:
        """The result for a committed invoice, with the display copy registered."""
        invoice = VarnirInvoice(
            id=invoice_id,
            path=f"/pay/{invoice_id}",
            url=f"{self.config.api_base_url.rstrip('/')}/pay/{invoice_id}",
            wallets=[wallet["wallet"]],
            address=wallet["address"],
            chain=cfg.alias,
            token=token_key,
            amount=from_raw_amount(amount_raw, decimals),
            raw_amount=amount_raw,
            amount_adjusted=adjusted,
            wallet_id=wallet["id"],
            expires_at=expires,
            umid=umid,
            tenant=(
                VarnirInvoiceTenant(id=tenancy["id"], shard_id=tenancy["shardId"], fees=tenancy["fees"])
                if tenancy
                else None
            ),
        )
        try:
            shown = self.register_invoice(
                invoice_id, name=name, description=description, reference=reference,
                callback_url=callback_url,
            )
        except VarnirError as error:
            # The invoice exists and is payable. Raising here would hide its id and
            # invite a second create, so it is returned unregistered.
            return _replace_invoice(invoice, registered=False, registration_error=error.message)
        path = shown.get("url") if isinstance(shown, dict) else None
        if isinstance(path, str) and path:
            return _replace_invoice(
                invoice, path=path, url=f"{self.config.api_base_url.rstrip('/')}{path}"
            )
        return invoice

    def _local_next_free(
        self, wallet_id: str, cfg: Any, token_key: str, current_raw: str, asked_raw: str,
        error: BaseException, ctx: Optional[Dict[str, Any]] = None,
    ) -> str:
        """The next free amount, computed HERE from a fresh agreed read of the wallet with the SDK's
        own ``next_free_invoice_amount`` (never the number a node wrote in its refusal). Accepted
        only if strictly above ``current_raw`` and at most ``_NEXT_FREE_MAX_STEPS`` above the asked
        amount (the contract's open-entry bound); otherwise the clash is raised WITHOUT a next amount."""
        fresh, _ = self._invoice_read([wallet_id])[wallet_id]
        free = (
            next_free_invoice_amount(fresh, cfg.ledger_code, token_key, current_raw, int(time.time() * 1000))
            if isinstance(fresh, dict)
            else None
        )
        if free is not None and len(free) > _MAX_AMOUNT_DIGITS:
            raise _next_amount_too_long(ctx)
        if free is None or not int(current_raw) < int(free) <= int(asked_raw) + _NEXT_FREE_MAX_STEPS:
            raise VarnirError(
                VarnirErrorCode.CONTRACT_REJECTED,
                "This amount is taken on the wallet, but the next free amount could not be worked out "
                "from an agreed read of it (the ledger node's own figure is not followed). Nothing "
                "was adjusted; use another amount or wallet.",
                cause=error,
            ) from error
        return free

    @staticmethod
    def _amount_taken_error(amount_raw: str, free: str) -> VarnirError:
        error = VarnirError(
            VarnirErrorCode.CONTRACT_REJECTED,
            f"Invoices - INVOICE_AMOUNT_TAKEN {free}: an open invoice on this wallet already asks "
            f"for {amount_raw}, and nothing was adjusted. Use {free} (the next free amount), "
            "another wallet, or on_amount_taken='next_free'",
        )
        # Set here, where the SDK computed it from an agreed read: never parsed from node text.
        error.next_free_amount = free
        return error

    def register_invoice(
        self,
        invoice_id: str,
        *,
        name: str,
        description: Optional[str] = None,
        reference: Optional[str] = None,
        callback_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Save the scanner's display copy of a ledger invoice this identity created.

        ``POST /api/invoices`` with ``ledgerInvoiceId``: the scanner reads the
        invoice from the ledger, proves it was made by ``Varnir.Invoices``
        ``create``, and keeps the name, description, reference and webhook URL
        (which the ledger does not hold) beside it. The amount, asset, wallet and
        expiry are the ledger's, never this request's. Retried while the scanner
        has not yet seen a just-created invoice. Safe to call again after a
        refusal (a reference already in use, a bad callback URL).
        """
        body = json_body(
            owner=self.identity,
            ledgerInvoiceId=invoice_id,
            name=name,
            description=description,
            reference=reference,
            callbackUrl=callback_url,
        )
        attempt = 0
        while True:
            try:
                # Re-signed on every attempt: the signature covers a timestamp.
                response = self._api_signed("POST", "/api/invoices", "POST /api/invoices", body)
                return response if isinstance(response, dict) else {}
            except VarnirError as error:
                if attempt >= self._invoice_register_retries or not _REGISTER_LAG.search(
                    error.message or ""
                ):
                    raise
                attempt += 1
                time.sleep(self._invoice_register_retry_delay)

    def cancel_invoice(self, invoice_id: str, *, fixed_expire_at: Optional[int] = None) -> VarnirInvoiceCancel:
        """Cancel an open ledger invoice this identity created (``Varnir.Invoices`` ``cancel``).

        Reads the invoice from the ledger for its wallet, builds and signs the
        ``cancel`` locally and sends it. The amount is free again at once. A
        refusal that follows a node that timed out re-reads the invoice: cancelled
        by us means done (``VarnirInvoiceCancel``), anything else is ``OUTCOME_UNKNOWN``. The
        scanner's display copy follows from the ledger's ``invoice-cancelled``
        event; nothing is sent to the scanner. Raises ``NOT_FOUND`` (no such
        invoice), ``NOT_OWNER`` (another identity made it) or
        ``ALREADY_SETTLED`` (it is paid, cancelled or expired already).
        """
        contract = self._invoices_contract()
        if not isinstance(invoice_id, str) or not _HEX64.fullmatch(invoice_id):
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "cancel_invoice: the invoice id is 64 hex characters."
            )
        self._require_invoice_quorum("cancel_invoice")
        doc, why = self._invoice_read([invoice_id])[invoice_id]
        if not isinstance(doc, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(VarnirErrorCode.NOT_FOUND, f"invoice {invoice_id} is not on the ledger ({why}).")
            # A failed read is never "not found": the invoice may be open and payable.
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"invoice {invoice_id} could not be read from the ledger nodes ({why or 'no answer'}). "
                "Nothing was signed. Try again.",
            )
        if doc.get("kind") != "varnir.invoice":
            raise VarnirError(VarnirErrorCode.NOT_FOUND, f"{invoice_id} is not an invoice.")
        if doc.get("creator") != self.identity:
            raise VarnirError(
                VarnirErrorCode.NOT_OWNER, "only the identity that created an invoice may cancel it."
            )
        if doc.get("state") != "open":
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED, f"this invoice is {doc.get('state')}, not open."
            )
        wallet = doc.get("wallet")
        if not isinstance(wallet, str) or not _HEX64.fullmatch(wallet):
            raise VarnirError(VarnirErrorCode.NOT_FOUND, "the invoice names no wallet.")
        tx = invoice_cancel_tx(
            contract=contract,
            creator=self.identity,
            invoice=invoice_id,
            wallet=wallet,
            namespace=self.config.namespace,
            fixed_expire_at=fixed_expire_at,
        )
        try:
            response = self._submit(tx, sig_key=self.identity)
        except VarnirError as error:
            if not getattr(error, "after_transport_failure", False):
                raise
            fresh, _ = self._invoice_read([invoice_id])[invoice_id]
            if isinstance(fresh, dict) and fresh.get("state") == "cancelled" and fresh.get("creator") == self.identity:
                closed = fresh.get("closedUmid")
                return VarnirInvoiceCancel(id=invoice_id, umid=closed if isinstance(closed, str) else None)
            if isinstance(fresh, dict) and fresh.get("state") in ("paid", "expired", "cancelled"):
                raise VarnirError(
                    VarnirErrorCode.ALREADY_SETTLED,
                    f"this invoice is {fresh.get('state')}, not open.",
                    cause=error,
                ) from error
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "A cancel may have committed: a node did not answer and the next refused it. "
                "Read the invoice before trying again. The ledger said: " + (error.message or ""),
                cause=error,
            ) from error
        umid = response.get("$umid") if isinstance(response, dict) else None
        return VarnirInvoiceCancel(id=invoice_id, umid=str(umid) if umid else None)

    def pay_invoice(
        self,
        invoice_id: str,
        *,
        fixed_expire_at: Optional[int] = None,
        tenant: Optional[Dict[str, str]] = None,
        as_member: str = "allow",
    ) -> VarnirInvoicePayment:
        """Pay an open ledger invoice, hub or tenancy, from this identity's balance (``Varnir.CryptoTransfer`` ``payinvoice``).

        One transaction, no L1 transfer. Everything signed is read from agreed ledger nodes first and
        refused before signing when it cannot be paid: ``NOT_FOUND``, ``ALREADY_SETTLED`` (not open,
        expired, or already paid), ``VALIDATION`` (your own invoice, a held payment already reserves
        it), ``INSUFFICIENT_BALANCE`` (below the amount, plus the payer's own tenancy fee when tagged).
        While the ledger's ``payInvoice.enabled`` switch is off the ledger refuses. A lost reply
        re-reads the invoice: paid by this identity is ``ALREADY_SETTLED``, anything else
        ``OUTCOME_UNKNOWN``. A first payment to this merchant is held 24 hours (``held``, ``hold``);
        over a co-sign threshold nothing moves and ``proposal`` is set. ``send`` never routes here.

        A tenancy invoice names its creator's shard (worked out as the ledger proves it) and is refused
        with the retryable ``NODE_UNREACHABLE`` when that shard cannot be worked out now or the tenancy
        cannot price the payment (copy unusable, or no ``invoice.service`` credit price).

        A tenancy MEMBER always pays tagged (decisions 2026-11-29 Q1, Q2): automatically for a member of
        the invoice's own tenancy, otherwise only with ``tenant={"id": <master id>}`` naming its tenancy
        (``VALIDATION`` without it). A tenancy that signs every transfer itself (signing live) is
        ``TENANT_NEEDS_GATEWAY`` (Q5). A payment that names a tenancy and would need a co-signer's or the
        treasury's approval, or a tagged one from a key with a spending policy, is ``VALIDATION`` (Q4) -
        except (M-B) a member's TAGGED payment once tag-free tenancy fees are on
        (:meth:`read_tag_free_fees_on`, read fresh just before signing; any failure reads OFF): the ledger
        then enforces the policy, and one that needs approval is raised as a proposal with the payer's
        tenancy fee held in escrow (``proposal.tenant_fee``; :meth:`confirm_transfer` confirms it). An
        untagged payment of a tenancy invoice that needs approval is refused either way.
        ``as_member="refuse"`` (default ``"allow"``) is for a surface that cannot name a tenancy: a payer
        with a live membership record signs nothing. Not yet proven live.
        """
        transfer = self.config.contracts["cryptoTransfer"]
        if not isinstance(invoice_id, str) or not _HEX64.fullmatch(invoice_id):
            raise VarnirError(VarnirErrorCode.VALIDATION, "pay_invoice: the invoice id is 64 hex characters.")
        named: Optional[str] = None
        if tenant is not None:
            named = tenant.get("id") if isinstance(tenant, dict) else None
            if not isinstance(named, str) or not _HEX64.fullmatch(named):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "pay_invoice: tenant.id is the tenancy master's 64-hex stream id.",
                )
        if fixed_expire_at is not None and (isinstance(fixed_expire_at, bool) or not isinstance(fixed_expire_at, int)):
            raise VarnirError(VarnirErrorCode.VALIDATION, "pay_invoice: fixed_expire_at is a time in ms.")
        if as_member not in ("allow", "refuse"):
            raise VarnirError(VarnirErrorCode.VALIDATION, "pay_invoice: as_member must be 'allow' or 'refuse'.")
        self._require_invoice_quorum("pay_invoice")
        self._require_key("pay_invoice")
        reads = self._invoice_read([invoice_id, self.identity])
        doc, why = reads[invoice_id]
        if not isinstance(doc, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(VarnirErrorCode.NOT_FOUND, f"invoice {invoice_id} is not on the ledger ({why}).")
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"invoice {invoice_id} could not be read from the ledger nodes ({why or 'no answer'}). "
                "Nothing was signed. Try again.",
            )
        now = int(time.time() * 1000)
        problem = pay_invoice_doc_problem(invoice_id, self.identity, doc, now, tenancy=True)
        if "error" in problem:
            raise VarnirError(VarnirErrorCode[problem["error"]["code"]], problem["error"]["message"])
        fields = problem["fields"]
        payer_doc = reads[self.identity][0]
        wallet_doc, _ = self._invoice_read([fields["wallet"]])[fields["wallet"]]
        funds = pay_invoice_funds_problem(invoice_id, fields, wallet_doc, payer_doc)
        if funds is not None:
            raise VarnirError(VarnirErrorCode[funds["code"]], funds["message"])
        expire_at = fixed_expire_at if fixed_expire_at is not None else now + LEDGER_TX_TTL_MS

        # The payer's tenancy (Q1, Q2): a member always pays tagged. ``at``: the latest the payment can reach the ledger.
        at = max(now, expire_at)
        if as_member == "refuse":
            here = pay_invoice_member_here_problem(payer_doc, at)
            if here is not None:
                raise VarnirError(VarnirErrorCode[here["code"]], here["message"])
        who = pay_invoice_payer_tenancy(doc, self.identity, payer_doc, at, named)
        if "lookup" in who:
            lookup = who["lookup"]
            record, record_why = self._invoice_read([lookup])[lookup]
            if record is None and not str(record_why).startswith("not found on"):
                raise VarnirError(
                    VarnirErrorCode.NODE_UNREACHABLE,
                    f"The tenancy {lookup} this identity's membership record names could not be read from the "
                    f"ledger nodes ({record_why or 'no answer'}). Nothing was signed. Try again.",
                )
            who = pay_invoice_payer_tenancy(doc, self.identity, payer_doc, at, named, record)
        if "error" in who:
            raise VarnirError(VarnirErrorCode[who["error"]["code"]], who["error"]["message"])
        member: Optional[Dict[str, Any]] = None
        if who["tenantId"]:
            member_id = who["tenantId"]
            master = self._tenancy_master(member_id)
            tm = payer_doc.get("tm") if isinstance(payer_doc, dict) else None
            rb = master.get("revokedBefore")
            revoked_before = rb if isinstance(rb, int) and not isinstance(rb, bool) else 0
            issued = tm.get("issued") if isinstance(tm, dict) else None
            # A member of the invoice's own tenancy whose record that tenancy has revoked is no member: it
            # pays untagged. A named tenancy is checked in full when the payment is built.
            if who["named"] or (isinstance(issued, int) and not isinstance(issued, bool) and issued > revoked_before):
                if _js_truthy(master.get("suspended")):
                    raise VarnirError(VarnirErrorCode.CONTRACT_REJECTED, _suspended_text(member_id))
                try:
                    mode = signing_mode(master)
                except ValueError as exc:
                    raise VarnirError(VarnirErrorCode.VALIDATION, f"{exc}. Nothing was signed.") from exc
                if mode != "membership":
                    raise VarnirError(
                        VarnirErrorCode.TENANT_NEEDS_GATEWAY,
                        f"This identity belongs to tenancy {member_id}, which signs every transfer itself (signing live): "
                        "a tagged invoice payment needs that tenancy's own signature, and its gateway cannot pay "
                        "invoices, so this invoice cannot be paid from the balance. Pay its address on L1. Nothing was signed.",
                    )
                member = {"tenantId": member_id, "master": master, "parent": None}
                if isinstance(master.get("parentId"), str):
                    member["parent"] = self._tenancy_master(master["parentId"])

        # The invoice's tenancy: the creator's shard, and whether the ledger can price the payment now.
        invoice_tenant: Optional[str] = None
        invoice_family: Optional[str] = None
        if fields["kind"] == "tenancy":
            shard_id, shard_state = self._invoice_shard(fields["tenantId"], fields["creator"])
            reason = invoice_unpriceable(shard_state, fields["tenantId"], at)
            if reason:
                raise VarnirError(
                    VarnirErrorCode.NODE_UNREACHABLE,
                    f"The invoice's tenancy cannot price this payment now ({reason}): the ledger would refuse it, and a "
                    "ledger payment cannot wait. Retry after the tenancy's next sync, or pay the invoice's address on "
                    "L1. Nothing was signed.",
                )
            invoice_tenant = shard_id
            # A tenancy's family root enters it: a sub-tenancy's copy names its parent.
            copy = shard_state.get("copy") if isinstance(shard_state, dict) else None
            parent_id = copy.get("parentId") if isinstance(copy, dict) else None
            invoice_family = parent_id if isinstance(parent_id, str) and _HEX64.fullmatch(parent_id) else fields["tenantId"]

        # Q4: a payment that names a tenancy is never raised for approval.
        if member is not None or fields["kind"] == "tenancy":
            try:
                own = self._signing_key_facts()
            except VarnirError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise VarnirError(
                    VarnirErrorCode.NODE_UNREACHABLE,
                    "This key's authority on the identity could not be read, so whether the payment needs approval "
                    "is unknown. Nothing was signed. Try again.",
                    cause=exc,
                ) from exc
            give = {"network": fields["network"], "token": fields["token"], "amount": fields["amount"]}
            approval = pay_invoice_approval_problem(
                payer_doc, own, give, tagged=member is not None, tenancy_invoice=fields["kind"] == "tenancy"
            )
            # M-B: a member's tagged payment the switch-off rule refuses is checked again once the switch reads on
            # (fresh, just before signing; any failure reads off and keeps the refusal). The owner key's direct
            # payment is never refused here, so it never reads the switch.
            if approval is not None and member is not None and own is not None:
                try:
                    on = self.read_tag_free_fees_on(fresh=True) is True
                except Exception:  # noqa: BLE001 - fails closed
                    on = False
                if on:
                    approval = pay_invoice_approval_problem(
                        payer_doc, own, give, tagged=True, tenancy_invoice=fields["kind"] == "tenancy", tag_free_on=True
                    )
            if approval is not None:
                raise VarnirError(VarnirErrorCode[approval["code"]], approval["message"])

        payer_fee = "0"
        payer_shard: Optional[str] = None
        entry_label = invoice_family
        if member is not None:
            built = build_member_pay_invoice(
                contract=transfer,
                payer=self.identity,
                invoice=invoice_id,
                wallet=fields["wallet"],
                creator=fields["creator"],
                network=fields["network"],
                token=fields["token"],
                amount=fields["amount"],
                tenant_id=member["tenantId"],
                master=member["master"],
                parent=member["parent"],
                payer_state=payer_doc,
                expire_at=expire_at,
                namespace=self.config.namespace,
                invoice_tenant=invoice_tenant,
                now=now,
            )
            tx = built["tx"]
            payer_fee = built["quote"]["fee"]
            payer_shard = built["shardId"]
            # Routed by the payer's tenancy family: the tag writes its shard (the invoice's shard may be another family's).
            entry_label = built["entryLabel"]
            fees_problem = pay_invoice_funds_problem(invoice_id, fields, wallet_doc, payer_doc, payer_fee)
            if fees_problem is not None:
                raise VarnirError(VarnirErrorCode[fees_problem["code"]], fees_problem["message"])
        else:
            tx = pay_invoice_tx(
                contract=transfer,
                payer=self.identity,
                invoice=invoice_id,
                wallet=fields["wallet"],
                creator=fields["creator"],
                network=fields["network"],
                token=fields["token"],
                amount=fields["amount"],
                namespace=self.config.namespace,
                fixed_expire_at=expire_at,
                invoice_tenant=invoice_tenant,
            )
        service_fee = (
            invoice_quote(fields["fees"], fields["amount"])["serviceFee"]
            if fields["kind"] == "tenancy" and fields["fees"]
            else "0"
        )
        shard_ids: Dict[str, str] = {}
        if invoice_tenant:
            shard_ids["invoice"] = invoice_tenant
        if payer_shard:
            shard_ids["payer"] = payer_shard
        try:
            response = self._submit(tx, sig_key=self.identity, entry_label=entry_label)
        except VarnirError as error:
            if not getattr(error, "after_transport_failure", False):
                raise
            fresh, _ = self._invoice_read([invoice_id])[invoice_id]
            if isinstance(fresh, dict) and fresh.get("state") == "paid" and fresh.get("paidBy") == self.identity:
                raise VarnirError(
                    VarnirErrorCode.ALREADY_SETTLED, "this invoice was paid by this identity.", cause=error
                ) from error
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "A payment may have committed: a node did not answer and the next refused it. "
                "Read the invoice before paying again. The ledger said: " + (error.message or ""),
                cause=error,
            ) from error
        umid = response.get("$umid") if isinstance(response, dict) else None
        if not isinstance(umid, str) or not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the payment but returned no transaction id to track it by.",
            )
        result = self._read_send_response(response, "l2")
        if result.proposal is None and result.hold is not None:
            self._remember_hold(umid, result.hold)
        return VarnirInvoicePayment(
            invoice_id=invoice_id,
            umid=umid,
            held=result.hold is not None and result.proposal is None,
            hold=result.hold if result.proposal is None else None,
            proposal=result.proposal,
            service_fee=service_fee,
            payer_fee=payer_fee,
            shard_ids=shard_ids,
        )

    def _tenancy_master(self, tenant_id: str) -> Dict[str, Any]:
        """A tenancy master read with the agreed invoice read; nothing is signed when it fails."""
        master, why = self._invoice_read([tenant_id])[tenant_id]
        if not isinstance(master, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(
                    VarnirErrorCode.TENANT_READ_FAILED,
                    f"The tenancy {tenant_id} is not on the ledger nodes ({why}). Nothing was signed.",
                )
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"The tenancy {tenant_id} could not be read from the ledger nodes ({why or 'no answer'}). "
                "Nothing was signed. Try again.",
            )
        if master.get("kind") != "varnir.tenant" or master.get("tenantId") != tenant_id:
            raise VarnirError(
                VarnirErrorCode.TENANT_READ_FAILED, f"{tenant_id} is not a tenancy stream. Nothing was signed."
            )
        return master

    def _invoice_shard(self, tenant_id: str, creator: str) -> Any:
        """The invoice creator's shard of ``tenant_id`` (:func:`invoice_creator_shard` over agreed reads). A
        stream no agreeing nodes could read, or shard copies that do not settle on one shard (a reshard in
        flight), is the retryable ``NODE_UNREACHABLE``."""
        unreadable: List[str] = []

        def read_stream(stream_id: str) -> Any:
            doc, why = self._invoice_read([stream_id])[stream_id]
            if doc is None and not str(why).startswith("not found on"):
                unreadable.append(str(why) or "no answer")
            return doc

        try:
            return invoice_creator_shard(tenant_id, creator, read_stream)
        except Exception as exc:  # noqa: BLE001
            reason = (
                f"a stream could not be read from the ledger nodes: {unreadable[-1]}" if unreadable else str(exc)
            )
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"The invoice's tenancy shard for its creator could not be worked out ({reason}), so the payment "
                "cannot name it. Nothing was signed. Retry later, or pay the invoice's address on L1.",
                cause=exc,
            ) from exc

    def _confirm_invoice_tenant(self, invoice_id: Any) -> Optional[str]:
        """The ``$o.invoiceTenant`` a confirm of a ``payinvoice`` proposal must name (Varnir.CryptoTransfer re-runs
        every invoice check at the confirm): the invoice creator's shard of its tenancy, worked out now from the
        agreed read, as :meth:`pay_invoice` works it out; ``None`` for a hub invoice, and for a malformed tenancy one.
        The proposal does not record it: a reshard since the raise moves it. Nothing is signed; a read that fails is
        the retryable ``NODE_UNREACHABLE``."""
        if not isinstance(invoice_id, str) or not _HEX64.fullmatch(invoice_id):
            raise VarnirError(VarnirErrorCode.VALIDATION, "confirmTransfer: the proposal records no valid invoice id.")
        self._require_invoice_quorum("confirmTransfer")
        doc, why = self._invoice_read([invoice_id])[invoice_id]
        if not isinstance(doc, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(
                    VarnirErrorCode.NOT_FOUND, f"invoice {invoice_id} is not on the ledger ({why}). Nothing was signed."
                )
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"invoice {invoice_id} could not be read from the ledger nodes ({why or 'no answer'}). "
                "Nothing was signed. Try again.",
            )
        if invoice_tenancy_of(doc) != "tenancy":
            return None
        creator = doc.get("creator")
        if not isinstance(creator, str) or not _HEX64.fullmatch(creator):
            raise VarnirError(VarnirErrorCode.VALIDATION, "the invoice names no creator. Nothing was signed.")
        shard_id, _ = self._invoice_shard(doc["tenantId"], creator)
        return shard_id

    def _signing_key_facts(self) -> Optional[Dict[str, Any]]:
        """This client's key among the identity's ledger keys, as ``{stake, hash, policy}`` (the hash
        Varnir.Keys keeps the key's restrictions under), or ``None`` when it is not listed."""
        own = self.find_ledger_key(on_wire_public_key(public_key_for_private_key(self._require_key("pay_invoice"))))
        if own is None:
            return None
        return {"stake": own.stake, "hash": _sha256_hex(own.public_key), "policy": own.policy}

    # -- helpers for the ledger invoice -----------------------------------

    def _invoices_contract(self) -> str:
        contract = self.config.contracts.get("invoices")
        if not contract:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "Invoices are not on the ledger on this network (config.contracts has no "
                "'invoices'). Pass contracts={'invoices': <Varnir.Invoices id>} when the scanner "
                "has it switched on, or use create_scanner_invoice() where it has not.",
            )
        return contract

    @staticmethod
    def _invoice_expiry(
        now: int, base: int, expires_at: Optional[int], expires_in: Optional[int],
        allow_past: bool = False,
    ) -> int:
        if expires_at is not None and expires_in is not None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "Give either expires_at or expires_in, not both."
            )
        if expires_at is not None:
            expires = expires_at
        elif expires_in is not None:
            expires = base + int(expires_in) * 1000
        else:
            expires = base + INVOICE_DEFAULT_TTL_MS
        if isinstance(expires, bool) or not isinstance(expires, int):
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "The invoice's expiry must be a time (ms) after now."
            )
        if expires <= now and not allow_past:
            # (allow_past: a lookup-only retry token is in the past, and so may be the expiry
            # derived from it: that is the invoice being looked for, nothing is signed.)
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "The invoice's expiry must be a time (ms) after now."
            )
        if expires > now + 90 * 24 * 60 * 60 * 1000:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "An invoice may stay open at most 90 days on any ledger (30 by default).",
            )
        return expires

    def _invoice_asset(self, cfg: Any, currency: str):
        """``(token key, decimals, symbol)`` for ``currency``: ``native``, an address or a symbol.

        A token's address and decimals are SIGNED into the invoice, so they come from the token
        registry stream read through the agreed invoice read (quorum rules, never the gateway): a
        lying or stale gateway cannot make the SDK sign wrong decimals or another token's address.
        Unreadable is a retryable ``NODE_UNREACHABLE`` and nothing is signed; a disabled token is
        refused; a symbol that matches several tokens is ambiguous, never resolved by dropping entries."""
        text = (currency or "native").strip()
        if text.lower() in ("native", "#native"):
            return "#native", cfg.native_decimals, cfg.native_symbol
        is_address = _TOKEN_ADDRESS.fullmatch(text) is not None
        wanted = normalise_token_address(text) if is_address else None
        if is_address and text.startswith("T"):
            # The registry keys a Tron token by its hex address without the 41 prefix, not base58.
            # Decoded only on a Tron chain: elsewhere a T... string would alias an EVM token's bytes.
            if (registry_entry(cfg.ledger_code) or {}).get("family") != "tron":
                raise VarnirError(VarnirErrorCode.VALIDATION, f"a Tron address is not a token on {cfg.alias}.")
            try:
                payload = _base58check_decode(text)
            except VarnirError:
                payload = b""
            # The length check is defensive: 34 base58 characters always decode to 21 bytes.
            if len(payload) != 21 or payload[0] != 0x41:
                raise VarnirError(VarnirErrorCode.VALIDATION, f"{currency} is not a valid Tron address.")
            wanted = payload[1:].hex()
        registry = self._invoice_registry()
        matches = [
            t
            for t in registry
            if t.network.lower() == cfg.ledger_code.lower()
            and (
                t.address.lower() == wanted.lower()
                if wanted is not None
                else (t.symbol or "").lower() == text.lower()
            )
        ]
        live = [t for t in matches if t.enabled]
        if not live:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{currency} is "
                + ("disabled in" if matches else "not in")
                + f" the token registry for {cfg.alias}"
                + (", so it cannot be invoiced." if matches else ", so its decimals are unknown and an amount cannot be scaled safely.")
                + " See list_tokens().",
            )
        if len(live) != 1:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{currency!r} is ambiguous on {cfg.alias} ({len(live)} registry entries): give its address "
                "(list_tokens() shows them).",
            )
        token = live[0]
        decimals = token.decimals
        if isinstance(decimals, bool) or not isinstance(decimals, int) or not 0 <= decimals <= 36:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{currency} has no valid decimals (0 to 36) in the token registry for {cfg.alias}, so an "
                "amount cannot be scaled safely.",
            )
        return token.address, decimals, token.symbol or token.address

    def _invoice_registry(self) -> List[Any]:
        """The token registry, from the ledger nodes by the agreed invoice read (never a gateway)."""
        stream = self.config.token_registry_stream
        doc, why = self._invoice_read([stream])[stream]
        if doc is None and str(why).startswith("not found on"):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"The token registry stream is absent on the agreeing ledger nodes ({why}): no token "
                "can be invoiced on this network. Nothing was signed.",
            )
        if not isinstance(doc, dict) or not doc:
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"The token registry could not be read from the ledger nodes ({why or 'no answer'}), so the "
                "token's address and decimals cannot be confirmed. Nothing was signed. Try again.",
            )
        return self._registry_tokens(doc)

    def _invoice_wallet_from_ledger(self, wallet_id: str, has_token: bool = False) -> Dict[str, Any]:
        """A wallet named by id, read from the ledger: it must be this identity's.

        Only an ABSENCE the read nodes agree on is ``NOT_FOUND``. A read that failed (no quorum) is
        never "not found": with the retry token it is ``OUTCOME_UNKNOWN`` (a caller must not take it
        for "nothing was committed"), without it a retryable ``NODE_UNREACHABLE``."""
        if not isinstance(wallet_id, str) or not _HEX64.fullmatch(wallet_id):
            raise VarnirError(VarnirErrorCode.VALIDATION, "wallet_id is the wallet's 64-hex stream id.")
        doc, why = self._invoice_read([wallet_id])[wallet_id]
        if not isinstance(doc, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(VarnirErrorCode.NOT_FOUND, f"wallet {wallet_id} is not on the ledger ({why}).")
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN if has_token else VarnirErrorCode.NODE_UNREACHABLE,
                f"wallet {wallet_id} could not be read from the ledger nodes ({why or 'no answer'}): this says "
                "nothing about whether an earlier create committed. Nothing was signed. Try again.",
            )
        if doc.get("owner") != self.identity:
            raise VarnirError(
                VarnirErrorCode.NOT_OWNER, "an invoice is paid to a wallet its creator owns."
            )
        if not isinstance(doc.get("network"), str) or not isinstance(doc.get("address"), str) or not doc["address"]:
            raise VarnirError(VarnirErrorCode.VALIDATION, f"{wallet_id} is not a wallet.")
        chain_alias = chain_from_ledger_code(doc["network"])
        symbol = chain_config(chain_alias).native_symbol if chain_alias else ""
        wallet = VarnirWallet(
            id=wallet_id,
            address=doc["address"],
            chain=chain_alias or doc["network"],
            symbol=symbol,
            key_method=doc.get("keyMethod") or "standard",
        )
        return {
            "id": wallet_id,
            "address": doc["address"],
            "network": doc["network"],
            "state": doc,
            "wallet": wallet,
        }

    def _invoice_quorum(self) -> int:
        """The number of agreeing nodes an invoice read needs: the client's own ``node_read_quorum``
        when the configured invoices contract is the testnet's or ``allow_single_node_invoice_reads``
        is set, else at least 2. An explicit signal, never a guess from the config's name or hosts."""
        if self.config.contracts.get("invoices") == TESTNET_INVOICES_CONTRACT or self.allow_single_node_invoice_reads:
            return self.node_read_quorum
        return max(self.node_read_quorum, 2)

    def _require_invoice_quorum(self, action: str) -> None:
        """Refuses up front when too few ledger nodes are configured for the agreement the reads need."""
        need = self._invoice_quorum()
        have = len(self.config.ledger_nodes)
        if have < need:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{action}: give at least {need} ledger nodes (invoice reads need {need} agreeing nodes "
                "unless the invoices contract is the testnet's; allow_single_node_invoice_reads=True is "
                f"only for a private dev/test ledger). Got {have}.",
            )

    def _invoice_read(self, ids: List[str]) -> Dict[str, Any]:
        """The ledger read behind the pay-to address, the amount recompute, the token registry and the
        retry lookups.

        Its strength is ``node_read_quorum`` nodes agreeing (the default is ONE node): set 2 or more
        for agreement on the address. Unless the invoices contract is the testnet's (or
        ``allow_single_node_invoice_reads`` is set) at least 2 agreeing nodes are required whatever the
        setting, and the gateway fallback is NEVER used here (a gateway must not be able to name the
        address a customer pays or the decimals an amount is signed at)."""
        return self._read_agreed_streams(ids, quorum=self._invoice_quorum(), gateway_fallback=False)

    #: Backoff (seconds) between reads of a wallet this call has just claimed: AssignOwner returns when it
    #: commits, before every node has applied it. A class attribute so a test can shorten it.
    _claimed_wallet_read_delays: Sequence[float] = (0.25, 0.5, 1.0, 2.0, 4.0)

    def _invoice_wallet_view(
        self, wallet: VarnirWallet, cfg: Any, claimed: bool = False, ctx: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """A listed or claimed wallet, bound to its LEDGER state. The pay-to ``address`` and the wallet
        fields come from the agreed ledger document, never from the gateway's listing or claim
        answer (a lying or stale gateway could name another address for the id). ``problem`` is set,
        and the wallet is never signed for, when the ledger state is unreadable, is not owned by this
        identity, has no address, or is on another network than ``cfg``."""
        doc, why = self._invoice_read([wallet.id])[wallet.id]
        if claimed:
            # Read until the ledger shows the assignment (no owner yet is lag, not a lie). A
            # different owner, or an address other than the claim's, is not retried.
            for delay in self._claimed_wallet_read_delays:
                lagging = not isinstance(doc, dict) or doc.get("owner") in (None, "")
                if not lagging:
                    break
                time.sleep(delay)
                doc, _ = self._invoice_read([wallet.id])[wallet.id]
            if not isinstance(doc, dict) or doc.get("owner") in (None, ""):
                raise VarnirError(
                    VarnirErrorCode.OUTCOME_UNKNOWN,
                    f"The wallet this call claimed ({wallet.id}) is not yet visible as yours on the ledger "
                    f"nodes. {_signed_note(ctx)} Retry with wallet_id set to it: never claim again.",
                )
            if doc.get("address") != wallet.address:
                doc = {**doc, "owner": None}  # the claim answer named another address: not bound
        view: Dict[str, Any] = {
            "id": wallet.id,
            "address": None,
            "network": wallet.chain,
            "state": doc if isinstance(doc, dict) else None,
            "wallet": wallet,
            "problem": None,
            # A read that failed (no quorum) is an outage, not "unusable"; an absence the nodes
            # agree on is a wallet that does not exist (unusable, like the wallet_id path).
            "unreadable": not isinstance(doc, dict) and not str(why).startswith("not found on"),
        }
        if not isinstance(doc, dict):
            view["problem"] = (
                "the ledger nodes agree it does not exist"
                if str(why).startswith("not found on")
                else "its ledger state could not be read, so its pay-to address is unverified"
            )
        elif doc.get("owner") != self.identity:
            view["problem"] = "the ledger does not show this identity as its owner"
        elif not isinstance(doc.get("address"), str) or not doc["address"]:
            view["problem"] = "the ledger state has no address"
        elif not isinstance(doc.get("network"), str) or chain_from_ledger_code(doc["network"]) != cfg.alias:
            view["problem"] = f"the ledger shows it on {doc.get('network')!r}, not {cfg.alias}"
        elif doc["address"] != wallet.address:
            # The gateway's listing and the ledger disagree about the address of this id: never
            # sign for it (the Go and JVM ports do the same).
            view["problem"] = "the ledger's address differs from the gateway's listing"
        else:
            view["address"] = doc["address"]
            view["wallet"] = VarnirWallet(
                id=wallet.id,
                address=doc["address"],
                chain=cfg.alias,
                symbol=cfg.native_symbol,
                key_method=doc.get("keyMethod") or wallet.key_method,
            )
        return view

    @staticmethod
    def _invoice_wallet_problem(state: Any, tenant_id: Optional[str] = None) -> Optional[str]:
        """Why Varnir.Invoices would refuse this wallet state (the cheap checks, as its
        walletRefusal: a field counts when it is PRESENT, null included), else ``None``.
        ``tenant_id``: the creator's tenancy on a member-signed invoice, whose own deposit fee
        rule does not stop the wallet (another tenancy's does)."""
        if not isinstance(state, dict):
            return None
        if "role" in state and state["role"] != "deposit":
            return "it is not a deposit wallet"
        if "type" in state:
            return "it is not a wallet"
        if "utxoBook" in state or str(state.get("network", "")).lower() in (
            "btc", "btc-testnet4", "btc-signet", "btc-regtest",
        ):
            return "Bitcoin invoices are not paid on the ledger yet"
        for field_name, why in (
            ("signed", "it is a signing record"),
            ("btc", "it is a signing record"),
            ("sender", "it is a signing record"),
            ("umidActual", "it is a signing record"),
            ("preSignedStream", "it is a signing record"),
            ("replacedBy", "it was replaced: use its replacement"),
            ("retired", "it is retired"),
            ("mpcFrozen", "it is frozen"),
            ("mpcPurged", "it is purged"),
        ):
            if field_name in state:
                return why
        if "mpcProtocol" in state and "mpcCanary" not in state and not (
            isinstance(state.get("diffConfirmed"), dict) and state["diffConfirmed"].get("sig")
        ):
            return "the Advanced wallet has no canary signature or signed proof yet"
        rule = state.get("depositFeeRule")
        if rule is not None:
            if tenant_id and isinstance(rule, dict) and rule.get("tenantId") == tenant_id:
                return None
            return "it carries a tenancy's deposit fee, so only that tenancy's gateway can invoice on it"
        return None

    def _member_tenancy(self, cfg: Any, token_key: str, expire_at: int) -> Optional[Dict[str, Any]]:
        """The tenancy this identity's invoice belongs to, when it is a member (an unexpired ``tm``
        record, as Varnir.Invoices memberRecordOf reads it), with the terms a member-signed invoice
        carries: ``{id, version, shardId, fees}``; ``None`` for a hub invoice. Only a tenancy in
        membership signing whose CURRENT invoice fee rule has ``memberSigned: true`` takes one: any
        other is ``VALIDATION`` (the tenancy does not allow member-signed invoices). Read with the agreed invoice read; nothing is signed when
        it fails."""
        identity = self.identity
        own, own_why = self._invoice_read([identity])[identity]
        if not isinstance(own, dict):
            if str(own_why).startswith("not found on"):
                return None  # the ledger refuses a create by an identity it does not hold anyway
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"This identity's own stream could not be read from the ledger nodes ({own_why or 'no answer'}), "
                "so whether it belongs to a tenancy is unknown. Nothing was signed. Try again.",
            )
        tm = own.get("tm")
        now = int(time.time() * 1000)
        # No membership lease (2026-11-30): any ``tm`` record is a membership; ``expires`` is not read.
        if not isinstance(tm, dict):
            return None
        tenant_id = membership_master_of(tm)
        if not tenant_id:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "This identity belongs to a tenancy (an older membership record that does not name it), so the "
                "tenancy whose fees its invoice carries can't be found: no invoice can be created for it. "
                "Nothing was signed.",
            )
        master, why = self._invoice_read([tenant_id])[tenant_id]
        if not isinstance(master, dict):
            if str(why).startswith("not found on"):
                raise VarnirError(
                    VarnirErrorCode.TENANT_READ_FAILED,
                    f"The tenancy {tenant_id} this identity belongs to is not on the ledger nodes ({why}). "
                    "Nothing was signed.",
                )
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"The tenancy {tenant_id} could not be read from the ledger nodes ({why or 'no answer'}). "
                "Nothing was signed. Try again.",
            )
        if master.get("kind") != "varnir.tenant" or master.get("tenantId") != tenant_id:
            raise VarnirError(
                VarnirErrorCode.TENANT_READ_FAILED, f"{tenant_id} is not a tenancy stream. Nothing was signed."
            )
        if isinstance(master.get("parentId"), str):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "This identity belongs to a sub-tenancy, which has no invoice fees yet (v1): no invoice can "
                "be created for it. Nothing was signed.",
            )
        if _js_truthy(master.get("suspended")):
            raise VarnirError(
                VarnirErrorCode.CONTRACT_REJECTED,
                "This identity belongs to a suspended tenancy: its invoices are refused. Nothing was signed.",
            )
        try:
            mode = signing_mode(master)
        except ValueError as error:
            raise VarnirError(VarnirErrorCode.VALIDATION, str(error)) from error
        if mode != "membership":
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"This identity belongs to tenancy {tenant_id}, which signs every transaction itself (signing "
                f"mode '{mode}', not membership), so this tenancy does not allow member-signed invoices. "
                "Nothing was signed.",
            )
        fc = master.get("feeConfig")
        if (
            not isinstance(fc, dict)
            or not isinstance(fc.get("invoiceFee"), dict)
            or fc["invoiceFee"].get("memberSigned") is not True
        ):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"This identity belongs to tenancy {tenant_id}, and this tenancy does not allow member-signed "
                "invoices: ask the tenancy to allow them. Nothing was signed.",
            )
        # The ledger checks the lease at its own clock, at most at $expire.
        member = membership_problem(master, identity, own, max(now, expire_at))
        if member is not None:
            raise member
        try:
            fees = invoice_terms_for(master, fc.get("version"), cfg.ledger_code, token_key)
            shard_id = shard_stream_id(tenant_id, shard_index_for(identity, fc))
        except (ValueError, TypeError) as error:
            raise VarnirError(VarnirErrorCode.VALIDATION, f"{error}. Nothing was signed.") from error
        return {"id": tenant_id, "version": fc.get("version"), "shardId": shard_id, "fees": fees}

    #: ``create_scanner_invoice(new_wallets=...)``: how many times a POST refused only
    #: because the new wallets have not reached the wallet index yet is
    #: retried, and the pause before each retry (seconds). Class attributes so
    #: a test can set the delay to 0.
    _new_wallet_invoice_retries: int = 10
    _new_wallet_invoice_retry_delay: float = 1.5

    def create_scanner_invoice(
        self,
        *,
        wallet_ids: Optional[List[str]] = None,
        new_wallets: Optional[CreateInvoiceNewWallets] = None,
        name: str,
        amount: str,
        currency: str = "native",
        description: Optional[str] = None,
        reference: Optional[str] = None,
        callback_url: Optional[str] = None,
    ) -> VarnirInvoice:
        """Raise a SCANNER-ONLY invoice (``POST /api/invoices``), the pre-ledger path.

        **A fallback, not the default.** :meth:`create_invoice` creates the
        invoice on the ledger; this one makes a row in the scanner's database
        and nothing on the ledger, so the scanner (not the ledger) decides what
        pays it. Use it only on a deployment whose scanner has not switched
        invoices onto the ledger (no ``invoices`` contract in
        ``config.contracts``, as on the production network today). A scanner
        that HAS switched (testnet, from 2026-11-26) refuses it with
        ``INVOICE_ON_LEDGER``.

        Give either ``wallet_ids`` (wallets this identity already owns) or
        ``new_wallets``, not both. ``new_wallets`` gives the invoice its own
        brand-new wallets, one per distinct chain, each claimed and assigned to
        this identity first exactly as :meth:`create_wallet` does. Because a
        wallet payment only matches that wallet's invoices, two open invoices
        for the same amount never get mixed up. The new wallets are
        permanently yours and count towards your plan's wallet allowance, even
        if the invoice itself is then refused. With ``currency="native"`` only
        one chain is allowed, since a native coin belongs to one network. The
        created wallets come back on :attr:`VarnirInvoice.wallets`.

        Scope-gated on ``invoices:create``, so a key lacking it surfaces as
        :attr:`VarnirErrorCode.SCOPE_DENIED`.
        """
        if wallet_ids is not None and new_wallets is not None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "Give either wallets or newWallets, not both."
            )
        created = (
            self._create_invoice_wallets(new_wallets, currency)
            if new_wallets is not None
            else None
        )
        if created is not None:
            wallet_ids = [wallet.id for wallet in created]
        if not wallet_ids:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "create_invoice: at least one wallet is required."
            )

        # `owner` lets the server recognise a signature from this identity's OWN
        # key without any ledger read. It is REQUIRED, not merely harmless: with
        # the D1 api_keys store retired there is no lookup-by-public-key left,
        # so a request naming no owner has nothing to check the signature
        # against and is refused.
        body = json_body(
            owner=self.identity,
            walletIds=list(wallet_ids),
            name=name,
            amount=amount,
            currency=currency,
            description=description,
            reference=reference,
            callbackUrl=callback_url,
            # Marks the wallets as this invoice's own (the scanner records them
            # as invoice wallets, and refuses one any other invoice uses).
            # Absent - not false - otherwise, so that body is unchanged.
            newWallets=True if created is not None else None,
        )

        attempt = 0
        while True:
            try:
                # Re-signed on every attempt: the signature covers a timestamp.
                response = self._api_signed("POST", "/api/invoices", "POST /api/invoices", body)
                break
            except VarnirError as error:
                # New wallets are not waited for in Varnir's wallet index, which
                # is what the invoice route checks ownership against. For
                # wallets this call just created, that refusal is index lag,
                # not a real ownership problem: wait and send the same body
                # again.
                if (
                    created is None
                    or attempt >= self._new_wallet_invoice_retries
                    or not _WALLET_INDEX_LAG.search(error.message or "")
                ):
                    if error.code == VarnirErrorCode.NODE_UNREACHABLE:
                        # It may have been created; the same call again creates a second one.
                        error.retryable = False
                    if created is not None:
                        error.wallet_id = created[0].id
                    raise
                attempt += 1
                time.sleep(self._new_wallet_invoice_retry_delay)

        invoice_id, path = response.get("id"), response.get("url")
        if not invoice_id or not path:
            error = VarnirError(
                VarnirErrorCode.CONTRACT_REJECTED,
                "the invoice was accepted but came back without an id or URL.",
            )
            if created is not None:
                error.wallet_id = created[0].id
            raise error
        return VarnirInvoice(
            id=invoice_id,
            path=path,
            url=f"{self.config.api_base_url.rstrip('/')}{path}",
            wallets=created,
        )

    def _create_invoice_wallets(
        self, spec: CreateInvoiceNewWallets, currency: str
    ) -> List[VarnirWallet]:
        """The fresh wallets for ``create_invoice(new_wallets=...)``.

        One per distinct chain (by ledger code), all assigned in one
        AssignOwner transaction signed by this identity (``_claim_and_assign``).
        The shape is checked before anything is claimed, so an obviously
        invalid request uses up no wallets.
        """
        chains_in = getattr(spec, "chains", None)
        if isinstance(chains_in, (str, bytes)) or not isinstance(chains_in, (list, tuple)):
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "newWallets.chains must be a list of chains."
            )
        seen = set()
        chains: List[str] = []
        for chain in chains_in:
            code = chain_config(chain).ledger_code
            if code in seen:
                continue
            seen.add(code)
            chains.append(chain)
        if not chains:
            raise VarnirError(VarnirErrorCode.VALIDATION, "newWallets needs at least one chain.")
        if currency == "native" and len(chains) > 1:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "A native-coin invoice belongs to one network - give one chain, "
                "or use currency 'USDT'.",
            )
        key_method = spec.key_method or "standard"
        return self._claim_and_assign([(chain, key_method) for chain in chains])

    def list_invoices(self) -> List[VarnirInvoiceRecord]:
        """Every invoice this identity has raised, with its paid/unpaid status.

        What a selling agent polls to learn it got paid, since
        :meth:`create_invoice` alone only ever returns the freshly-created,
        always-unpaid state.

        Signed: identity ids are public, so the route authenticates the read
        rather than hand any caller a merchant's invoices. The key must be the
        identity's own or an attached key granted ``invoices:create``; a
        refusal surfaces classified, e.g. :attr:`VarnirErrorCode.SCOPE_DENIED`.
        """
        rows = self._api_signed(
            "GET",
            f"/api/users/{quote(self.identity)}/invoices",
            "GET /api/users/:id/invoices",
        )
        if not isinstance(rows, list):
            message = (
                rows.get("error") if isinstance(rows, dict) else None
            ) or "Listing invoices failed: the route did not answer with a list."
            raise VarnirError(classify_rejection_message(message), message)

        return [
            VarnirInvoiceRecord(
                id=row["id"],
                name=row.get("name"),
                amount=row.get("amount"),
                currency=row.get("currency"),
                paid=_truthy(row.get("paid")),
                created_at=row.get("created_at") or row.get("createdAt"),
                reference=row.get("reference"),
            )
            for row in rows
            if row.get("id")
        ]

    def get_invoice(self, invoice_id: str) -> Optional[VarnirInvoiceRecord]:
        """One invoice by id, or ``None`` if this identity has no such invoice.

        There is no dedicated single-invoice route, so this is
        :meth:`list_invoices` filtered client-side - the same one request a
        caller doing it themselves would make.
        """
        return next((i for i in self.list_invoices() if i.id == invoice_id), None)

    def get_webhook_settings(self) -> VarnirWebhookSettings:
        """This identity's webhook settings.

        Signed: the response carries the signing secret, so the route
        authenticates every method. Scope-gated on
        ``webhooks:manage``.
        """
        response = self._api_signed(
            "GET",
            f"/api/users/{quote(self.identity)}/webhook",
            "GET /api/users/:id/webhook",
        )
        return VarnirWebhookSettings(
            callback_url=response.get("callback_url"), secret=response.get("secret")
        )

    def set_webhook_url(self, callback_url: str) -> VarnirWebhookSettings:
        """Set or replace this identity's default callback URL."""
        response = self._api_signed(
            "PUT",
            f"/api/users/{quote(self.identity)}/webhook",
            "PUT /api/users/:id/webhook",
            json_body(callbackUrl=callback_url),
        )
        return VarnirWebhookSettings(
            callback_url=response.get("callback_url"), secret=response.get("secret")
        )

    def delete_webhook_url(self) -> None:
        """Remove the default callback.

        Per-invoice callbacks already set are unaffected - each is its own row,
        not derived from this.
        """
        self._api_signed(
            "DELETE",
            f"/api/users/{quote(self.identity)}/webhook",
            "DELETE /api/users/:id/webhook",
        )

    def get_deposit(self, chain: str, tx_hash: str) -> VarnirDepositStatus:
        """A single L1 deposit's status, from two independent best-effort signals.

        * **Has Varnir credited it?** Resolved only once ``Varnir.Deposit``'s
          commit has actually run. That route talks to one gateway at a time, so
          every configured gateway is tried in turn.
        * **Has the chain even seen it?** An independent RPC cross-check,
          read-only and needing no signature.

        The status is ``unknown`` rather than a hard "not found" when neither
        answers yes - see :class:`VarnirDepositStatus`.
        """
        alias = chain_config(chain).alias

        for gateway in self.config.gateways:
            try:
                credited = gateway_get([gateway], f"/d/{quote(tx_hash)}")
            except VarnirError:
                continue  # This gateway has not seen it. Another may have.
            if isinstance(credited, dict) and credited.get("umid"):
                return VarnirDepositStatus(
                    chain=alias,
                    tx_hash=tx_hash,
                    status="confirmed",
                    umid=credited["umid"],
                    user_stream=credited.get("userStream"),
                )

        try:
            verified = gateway_get(
                self.config.gateways, f"/pull-verify/{quote(alias)}/{quote(tx_hash)}"
            )
            if isinstance(verified, dict) and isinstance(verified.get("lookup"), dict):
                return VarnirDepositStatus(
                    chain=alias, tx_hash=tx_hash, status="pending", umid=None, user_stream=None
                )
        except VarnirError:
            # No configured pull provider covers this chain, or none could find
            # it right now. That reports 'unknown', NOT a hard not-found.
            pass

        return VarnirDepositStatus(
            chain=alias, tx_hash=tx_hash, status="unknown", umid=None, user_stream=None
        )

    def get_transfer(self, umid: str) -> Optional[Dict[str, Any]]:
        """A transaction's receipt, or ``None`` when the ledger has no record."""
        try:
            receipt = gateway_get(self.config.gateways, f"/receipt/{quote(umid)}")
        except VarnirError:
            return None
        # The gateway answers a miss with a bare string rather than a 404, so
        # the shape is the signal.
        return receipt if isinstance(receipt, dict) else None

    def wait_for_transfer(
        self,
        transfer: Any = None,
        *,
        timeout_seconds: float = 120.0,
        interval_seconds: float = 2.0,
        umid: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Polls :meth:`get_transfer` until the transfer reaches a terminal state.

        ``transfer`` is a umid, or anything with a ``umid`` (and optionally a
        ``hold``): a :class:`SendResult`, or a dict ``{"umid": ..., "hold": ...}``.

        Returns the receipt on success (``success`` ``True`` or absent, for a
        receipt shape predating that field). Raises ``CONTRACT_REJECTED`` the
        moment a receipt reports ``success: False`` - the terminal outcome
        Varnir.ConfirmWithdraw writes for a withdrawal that failed on L1 and was
        refunded back onto L2 - rather than hanging until timeout or resolving as
        if the withdrawal had gone through.

        A payment held by the new-recipient protection will not produce a
        receipt for up to 24 hours, far past any sensible timeout, so it is
        refused at once with ``WITHDRAWAL_HELD`` (``hold_until`` / ``hold_id``
        say when and which) instead of polled. Only a hold this call can SEE
        counts: the one passed in, or one this client's own ``send`` reported. Its
        state is re-read first (it may have been sped up or cancelled since); a
        read that fails falls back to what was known. A hold that was cancelled
        raises ``CONTRACT_REJECTED``; a released one polls as normal.

        On timeout it raises ``NOT_FOUND`` (the reference throws a plain
        ``Error``); that is a timeout on the READ, not evidence the transaction
        failed.

        NOT PINNED: the defaults (``timeout_seconds`` 120, ``interval_seconds``
        2), the timeout, and the memory of holds ``send`` reported.
        """
        if transfer is None:
            # The pre-parity spelling, wait_for_transfer(umid=...), still works.
            if umid is None:
                raise TypeError("wait_for_transfer() needs a transfer (a umid, or a SendResult)")
            transfer = umid
        if isinstance(transfer, str):
            umid, passed_hold = transfer, None
        elif isinstance(transfer, dict):
            umid, passed_hold = transfer["umid"], transfer.get("hold")
        else:
            umid, passed_hold = transfer.umid, getattr(transfer, "hold", None)

        known = self._known_holds.get(umid)
        known_hold = passed_hold or (known[0] if known is not None else None)
        if known_hold is not None:
            try:
                hold = self.get_transfer_hold(known_hold.id) or known_hold
            except Exception:
                hold = known_hold
            # Released is final (a released hold cannot be cancelled), so there is nothing left to remember.
            if hold.state in ("released", "released-early"):
                self._forget_hold(hold.id)
            if hold.state == "held":
                raise VarnirError(
                    VarnirErrorCode.WITHDRAWAL_HELD,
                    f"Transfer {umid} is held until {hold.until}: it is the first payment to this "
                    "recipient, and new-recipient protection holds it for 24 hours. Nothing has gone "
                    "out yet. The owner can cancel it or speed it up with the emailed code "
                    f"(cancel_held_transfer / speed_up_transfer on hold {hold.id}).",
                    hold_id=hold.id,
                    hold_until=hold.until,
                )
            if hold.state == "cancelled":
                raise VarnirError(
                    VarnirErrorCode.CONTRACT_REJECTED,
                    f"Transfer {umid} was held and then cancelled (hold {hold.id}); the full amount "
                    "went back to the sender's balance.",
                )
            # released / released-early: it now goes through the normal queue.

        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            receipt = self.get_transfer(umid)
            if receipt is not None:
                if receipt.get("success") is False:
                    confirmed = receipt.get("confirmed")
                    gas_fee = confirmed.get("gasFee") if isinstance(confirmed, dict) else None
                    suffix = f" (gas fee {gas_fee} charged)" if gas_fee else ""
                    raise VarnirError(
                        VarnirErrorCode.CONTRACT_REJECTED,
                        f"Transfer {umid} failed on-chain and was refunded{suffix}.",
                    )
                return receipt
            time.sleep(interval_seconds)

        raise VarnirError(
            VarnirErrorCode.NOT_FOUND,
            f"Transfer {umid} had not completed after {timeout_seconds}s. That is "
            f"a timeout on the READ, not evidence the transaction failed - the "
            f"ledger may still be indexing it.",
        )

    def list_transactions(
        self, *, from_index: int = 0, limit: int = 25, identity: str | None = None
    ) -> List[Any]:
        """Recent transactions for one identity.

        The value movements that identity took part in (l2 transfers, each leg
        of a swap, withdrawals, deposits), served by the scanner's D1 activity
        feed through the gateway's ``/transactions`` route - the same store the
        explorer renders.

        Defaults to THIS client's identity. It is a filter, not a credential:
        the feed is public. ``limit`` is capped at 100 server-side regardless
        of what is passed.
        """
        id = identity if identity is not None else self.identity
        response = gateway_get(
            self.config.gateways,
            f"/transactions?identity={quote(id, safe='')}&from={from_index}&limit={limit}",
        )
        return response if isinstance(response, list) else []
