"""Resting orders, fills, market orders and co-signed swaps.

An order's signature is verified **in-contract** against the maker's
authorities, so the order object's field order is as load-bearing as a
transaction's. Unlike a transaction, though, an order is read back off a
gateway before it is filled - so the round trip through JSON has to reproduce
the maker's bytes exactly, or no order read from a book could ever be filled.
"""

from __future__ import annotations

import hashlib
import logging
import math
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from ._api import json_body
from ._wallets import normalise_token_address
from .amounts import to_raw_amount
from .errors import VarnirError, VarnirErrorCode
from .keys import on_wire_public_key, same_public_key
from .networks import chain_config, to_ledger_code
from .order_proposals import (
    OrderProposal,
    PendingOrderApproval,
    held_order_hashes,
    is_instant_past,
    order_needs_approval,
    order_proposal_from_doc,
)
from .plan_limits import parse_plan_limit
from .signing import public_key_for_private_key, sign_payload
from .transactions import stamp_expiry
from .transport import gateway_get, gateway_post
from .config import contract_ref

_log = logging.getLogger("varnir")

__all__ = [
    "OrderLeg",
    "SignedOrder",
    "PlacedOrder",
    "AwaitingApprovalOrder",
    "OrderBookEntry",
    "MarketOrderResult",
    "SwapLeg",
    "SwapTx",
    "OrdersMixin",
]

#: Basis-point denominator. 1 bps = 1/10000 = 0.01%.
BPS_DENOMINATOR = 10_000

#: A market order's default tolerance below the best crossing rate: 0.5%.
DEFAULT_MARKET_SLIPPAGE_BPS = 50

NATIVE_TOKEN_KEY = "#native"


def _safe_int(value: Any) -> Optional[int]:
    """A raw amount as an exact integer, or ``None`` when it is not a plain
    decimal-integer string - so a malformed book row degrades instead of raising."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value >= 0 else None
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return None


def _safe_number(value: Any) -> Optional[int]:
    """``Number(value)`` when finite, as an int (an order's ``expire`` is whole ms)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value == value and abs(value) != float("inf"):
        return int(value)
    if isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return None
        return int(number) if number == number and abs(number) != float("inf") else None
    return None


def _describe(error: BaseException) -> str:
    return error.message if isinstance(error, VarnirError) else str(error)


@dataclass(frozen=True)
class OrderLeg:
    """One side of a trade: an asset and how much of it."""

    chain: str
    amount: str
    token: Optional[str] = None


@dataclass(frozen=True)
class SignedOrder:
    """An order and the maker's signature over it.

    ``order`` is kept as the exact object that was signed. The contract
    re-serialises it to verify the signature and recompute the hash, so it must
    never be rebuilt from parts - a different key order is a different
    signature.
    """

    order: Dict[str, Any]
    sig: str
    order_hash: str

    def canonical(self) -> str:
        """The order's canonical bytes - what was signed and hashed."""
        from activeledger import canonical_json

        return canonical_json(self.order)


@dataclass(frozen=True)
class PlacedOrder(SignedOrder):
    """What :meth:`OrdersMixin.place_order` returns for an order that can trade
    on this key's own signature: ``status`` is ``"posted"``."""

    status: str = "posted"


@dataclass(frozen=True)
class AwaitingApprovalOrder(SignedOrder):
    """What :meth:`OrdersMixin.propose_order` (or :meth:`OrdersMixin.place_order`
    for an order that needs a second key) returns: nothing is held yet.
    ``proposal`` is the proposal's stream id, what ``approve_order`` takes;
    ``expires_at`` is how long it can be approved, when the ledger said."""

    status: str = "awaiting_approval"
    proposal: str = ""
    umid: str = ""
    expires_at: Optional[str] = None


@dataclass(frozen=True)
class OrderBookEntry:
    """A resting order as the gateway's book holds it."""

    order: Dict[str, Any]
    sig: Optional[str]
    order_hash: str
    #: When the gateway first saw it. Used for price-time priority.
    received_at: int


@dataclass(frozen=True)
class MarketOrderResult:
    """What a market order actually did."""

    fills: List[Tuple[str, str]]
    spent_give: str
    received_want: str
    unfilled_give: str


@dataclass(frozen=True)
class SwapLeg:
    """One side of a direct swap: who, and what they put in."""

    identity: str
    chain: str
    amount: str
    token: Optional[str] = None


class SwapTx:
    """A co-signed swap, part-built.

    Both parties sign the SAME transaction, so this is passed between them
    gathering signatures. :attr:`body` must not be rebuilt once anyone has
    signed: each signature covers the exact bytes as they stood.
    """

    def __init__(self, body: Dict[str, Any]) -> None:
        self.body = body
        self.sigs: Dict[str, str] = {}

    def canonical(self) -> str:
        """The exact bytes each party signs."""
        from activeledger import canonical_json

        return canonical_json(self.body)

    def envelope(self) -> Dict[str, Any]:
        """The full envelope, as submitted."""
        return {"$tx": self.body, "$sigs": dict(self.sigs)}


class OrdersMixin:
    """The exchange surface."""

    def _require_swap_contract(self, what: str) -> str:
        contract = self.config.contracts.get("swap")
        if not contract:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{what}: this network has no Varnir.Swap contract configured. "
                f"Deploy it and set its id before trading.",
            )
        return contract

    def _resolve_asset_leg(self, leg, label: str) -> Dict[str, str]:
        config = chain_config(leg.chain)
        token_key = NATIVE_TOKEN_KEY
        decimals = config.native_decimals

        if leg.token is not None:
            normalised = normalise_token_address(leg.token)
            described = self.get_token(config.ledger_code, normalised)
            if described is None or described.decimals is None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"{leg.token} is not in the token registry for {leg.chain}, so "
                    f"its decimals are unknown and the {label} amount cannot be "
                    f"scaled safely.",
                )
            token_key = normalised
            decimals = described.decimals

        return {
            "network": config.ledger_code,
            "token": token_key,
            "amount": to_raw_amount(leg.amount, decimals),
        }

    def create_order(
        self,
        *,
        give: OrderLeg,
        want: OrderLeg,
        expire_ms: int,
        salt: Optional[str] = None,
    ) -> SignedOrder:
        """Sign a resting order, off-ledger. Nothing is submitted.

        **Field order here IS the signed message.** The contract re-serialises
        this exact object to verify the signature and recompute the hash, so it
        must not be reordered. ``domain`` binds the order to this deployment.

        ``salt`` is an idempotency handle: the same salt reproduces the same
        signed bytes and the same order hash on a retry. A fresh random one by
        default.
        """
        from activeledger import canonical_json

        swap_contract = self._require_swap_contract("create_order")
        private_key = self._require_key("create_order")

        give_leg = self._resolve_asset_leg(give, "order give")
        want_leg = self._resolve_asset_leg(want, "order want")
        # Advisory phantom-order guard: a new order's `give` cannot exceed what
        # is still AVAILABLE (total minus what other open orders already
        # reserve), or one of them would be left unfillable. Best-effort - see
        # _assert_within_available.
        self._assert_within_available(
            give_leg["network"], give_leg["token"], give_leg["amount"], "createOrder"
        )

        if salt is not None:
            candidate = salt[2:] if salt.lower().startswith("0x") else salt
            if not candidate or any(c not in "0123456789abcdefABCDEF" for c in candidate):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "create_order: salt must be a hex string when supplied.",
                )
            salt_hex = salt
        else:
            salt_hex = secrets.token_hex(32)

        order = {
            "maker": self.identity,
            "give": give_leg,
            "want": want_leg,
            "expire": expire_ms,
            "salt": salt_hex,
            "domain": {"namespace": self.config.namespace, "contract": swap_contract},
        }

        canonical = canonical_json(order)
        return SignedOrder(
            order=order,
            sig=sign_payload(canonical, private_key),
            # Exactly as Varnir.Swap computes it: hex SHA-256 of the canonical
            # JSON.
            order_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )

    def fill_order(
        self,
        signed: SignedOrder,
        *,
        fill_amount: Optional[str] = None,
        min_receive: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fill a maker's resting order. THIS client is the taker.

        One ledger transaction settles both legs or neither.

        **Partial fills:** pass ``fill_amount`` - a portion of the order's
        ``want``, in smallest units. The maker's give is pro-rata at the order's
        OWN signed rate, and that must divide evenly: a fill leaving a
        fractional smallest unit is rejected here and by the contract, so no
        dust is ever created. The fill amount is NOT part of the maker's
        signature, so a partial fill needs no new signature from them.

        **Taker limit:** ``min_receive`` is this fill's own floor. A fill always
        settles at the maker's signed rate, never worse for the taker, so this
        only ever rejects a fill paying out LESS than the floor - it never
        changes the settled rate.
        """
        swap_contract = self._require_swap_contract("fill_order")

        maker = signed.order["maker"]
        if maker == self.identity:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "you cannot fill your own order (maker and taker are the same identity).",
            )

        want, give = signed.order["want"], signed.order["give"]
        want_amount, give_amount = int(want["amount"]), int(give["amount"])

        fill_want = want_amount
        if fill_amount is not None:
            if not fill_amount.isdigit():
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "fill_amount must be a decimal integer string in smallest units.",
                )
            fill_want = int(fill_amount)
            if fill_want <= 0:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION, "fill_amount must be greater than 0."
                )
            if fill_want > want_amount:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"fill_amount {fill_amount} exceeds the order's want of {want_amount}.",
                )
            if (give_amount * fill_want) % want_amount != 0:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"a partial fill of {fill_amount} does not divide the order "
                    f"evenly (give {give_amount} / want {want_amount}) - it would "
                    f"leave fractional-unit dust. Pick a fill amount where give x "
                    f"fill is divisible by want.",
                )

        if min_receive is not None:
            if not min_receive.isdigit():
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    "min_receive must be a decimal integer string in smallest units.",
                )
            if int(min_receive) <= 0:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION, "min_receive must be greater than 0."
                )

        taker: Dict[str, Any] = {
            "$stream": self.identity,
            "network": want["network"],
            "token": want["token"],
            "amount": str(fill_want),
        }
        # Appended only when supplied, so an omitted min_receive leaves the
        # signed bytes identical to a build from before the option existed.
        if min_receive is not None:
            taker["minReceive"] = min_receive

        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "fill",
            # The taker GIVES this fill's portion of the order's want leg, and
            # signs. The maker rides in $o - writable without the maker signing
            # - carrying its signed order for the contract to verify.
            "$i": {"taker": taker},
            "$o": {"maker": {"$stream": maker, "order": signed.order, "sig": signed.sig}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)
        if not response.get("$umid"):
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the fill but returned no transaction id to track it by.",
            )
        return response

    def match_orders(self, a: SignedOrder, b: SignedOrder) -> Dict[str, Any]:
        """Settle an auto-match: both parties rest, this client submits.

        Neither party is live, so both ride in ``$o`` and ``Varnir.Swap``
        verifies both order signatures in-contract. Funds move ONLY by those two
        verified signatures; this client authorises the submission, never any
        fund movement, so only the traders' signatures move funds.

        Full-fill only: the two orders must be exact counterparts.
        """
        swap_contract = self._require_swap_contract("match_orders")

        if a.order["maker"] == b.order["maker"]:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "cannot match two orders from the same identity (self-trade).",
            )

        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "match",
            # `submitter`, NOT `matcher`. Varnir.Swap reads
            # `this.transactions.$i.submitter` and throws "Match needs a
            # submitter ($i.submitter)" when it is absent, so every match
            # this port ever sent was refused outright. All three of the
            # first ports shared the wrong name; the Rust port caught it,
            # against the recorded request vectors, which is the only reason
            # anyone looked.
            "$i": {"submitter": {"$stream": self.identity}},
            "$o": {
                "a": {"$stream": a.order["maker"], "order": a.order, "sig": a.sig},
                "b": {"$stream": b.order["maker"], "order": b.order, "sig": b.sig},
            },
        }
        stamp_expiry(tx)
        return self._submit(tx, sig_key=self.identity)

    def cancel_order(self, order_hash: str) -> Dict[str, Any]:
        """Cancel a resting order. The maker signs its own cancel."""
        swap_contract = self._require_swap_contract("cancel_order")

        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "cancel",
            "$i": {"maker": {"$stream": self.identity, "orderHash": order_hash}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)

        # Best-effort fan-out. The cancel above already committed the terminal
        # marker ON-LEDGER, so the order can never be filled from this point on
        # - this only tells each gateway to drop it from its in-memory book NOW
        # rather than waiting for its own periodic sweep.
        try:
            self.prune_order(order_hash)
        except VarnirError:
            pass  # The sweep remains the backstop, and the cancel succeeded.

        return response

    def prune_order(self, order_hash: str) -> None:
        """Ask every gateway to drop an order from its in-memory book now.

        A propagation speed-up, never the authority: the on-ledger marker is
        what makes an order unfillable.
        """
        gateway_post(self.config.gateways, "/order/prune", {"orderHash": order_hash})

    def post_order(self, signed: SignedOrder) -> None:
        """Publish a signed order to every gateway's book.

        Each gateway keeps its own book, so this fans out rather than failing
        over - an order posted to one gateway is invisible to takers reading
        another. One gateway succeeding is enough to be tradeable.
        """
        payload = {"order": signed.order, "sig": signed.sig, "orderHash": signed.order_hash}

        failures: List[str] = []
        refusals: List[VarnirError] = []
        unanswered = False
        posted = 0
        for gateway in self.config.gateways:
            try:
                answer = gateway_post([gateway], "/order", payload)
                if isinstance(answer, dict) and answer.get("status") == "fail":
                    # The gateway's open-orders plan cap (minigate's
                    # order-plan-gate).
                    plan_refusal = parse_plan_limit(answer)
                    if plan_refusal:
                        raise VarnirError(
                            VarnirErrorCode.PLAN_LIMIT,
                            plan_refusal["error"],
                            plan_limit=plan_refusal,
                        )
                    # The gateway's approval gate (treasury trading 5.13): this
                    # order needs a second key's approval before it can rest.
                    # See place_order.
                    if answer.get("code") == "APPROVAL_REQUIRED":
                        raise VarnirError(
                            VarnirErrorCode.TREASURY_GATED,
                            answer.get("error") or "Order needs approval",
                        )
                    raise VarnirError(
                        VarnirErrorCode.CONTRACT_REJECTED,
                        str(answer.get("error") or "order rejected"),
                    )
                if not isinstance(answer, dict) or answer.get("status") != "ok":
                    # Only "ok" says it is booked; anything else (a proxy's
                    # page) says nothing.
                    raise VarnirError(
                        VarnirErrorCode.NODE_UNREACHABLE, "the gateway gave no readable answer"
                    )
                posted += 1
            except Exception as exc:  # every gateway is tried (allSettled)
                failures.append(f"{gateway}: {_describe(exc)}")
                if isinstance(exc, VarnirError) and exc.code in (
                    VarnirErrorCode.PLAN_LIMIT,
                    VarnirErrorCode.TREASURY_GATED,
                    VarnirErrorCode.CONTRACT_REJECTED,
                ):
                    refusals.append(exc)
                else:
                    unanswered = True

        if posted == 0:
            if not failures:
                raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "no gateway to post the order to")
            named = [
                refusal
                for code in (VarnirErrorCode.PLAN_LIMIT, VarnirErrorCode.TREASURY_GATED)
                for refusal in refusals
                if refusal.code == code
            ]
            # A gateway that did not answer may have booked the order, so a
            # refusal from another is the answer only when every one refused.
            if named and not unanswered:
                raise named[0]
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                (
                    "the order may be resting: not every gateway answered. "
                    "Check your open orders before placing it again. "
                    if unanswered
                    else "no gateway accepted the order: "
                )
                + "; ".join(failures),
                cause=named[0] if named else None,
                # One of them may have booked it; placing it again signs a second order.
                retryable=False,
            )

    def _get_order_book_rows(self) -> List[Any]:
        """The raw book rows, from the first gateway that answers.

        ``/book/orders`` first: on 2026-10-20 the one-segment ``/orders``
        answered the ledger's ``LEVEL_NOT_FOUND`` without reaching the gateway's
        handler. An older gateway has no ``/book/orders``, so fall back to
        ``/orders`` when it is not a list. Ported from ``getOrderBook``.
        """
        try:
            book = gateway_get(self.config.gateways, "/book/orders")
        except Exception:
            book = None
        if isinstance(book, list):
            return book
        legacy = gateway_get(self.config.gateways, "/orders")
        return legacy if isinstance(legacy, list) else []

    def get_order_book(self) -> List[OrderBookEntry]:
        """Every resting order the gateways are carrying."""
        book = self._get_order_book_rows()

        return [
            OrderBookEntry(
                order=row["order"],
                sig=row.get("sig"),
                order_hash=row["orderHash"],
                received_at=int(row.get("receivedAt") or 0),
            )
            for row in book
            if isinstance(row, dict) and isinstance(row.get("order"), dict) and row.get("orderHash")
        ]

    def market_order(
        self,
        *,
        give: OrderLeg,
        want_network: str,
        want_token: Optional[str] = None,
        max_slippage_bps: int = DEFAULT_MARKET_SLIPPAGE_BPS,
    ) -> MarketOrderResult:
        """Fill against the best-priced resting orders that cross this taker.

        **Crossing:** a market order sets NO floor on what it wants back, so
        every resting order on the matching asset pair crosses it. Only the RATE
        differs, which is what the ranking is for.

        **Ranking:** by the maker's own signed rate - most want-asset per unit
        spent - comparing cross-multiplied so there is no division and no
        rounding. Ties break by earliest seen: price-time priority.

        **Slippage:** ``max_slippage_bps`` sets the floor carried into the fill
        as ``min_receive``, so the CONTRACT enforces it rather than this client
        trusting the book it read.
        """
        self._require_swap_contract("market_order")

        if not isinstance(max_slippage_bps, int) or not 0 <= max_slippage_bps < BPS_DENOMINATOR:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "max_slippage_bps must be an integer in [0, 10000) (basis points, "
                "10000 = 100%).",
            )

        give_leg = self._resolve_asset_leg(give, "market order give")
        give_network, give_token = give_leg["network"], give_leg["token"]
        budget = int(give_leg["amount"])

        # Accepts either the alias or the ledger code, matching give.chain.
        want_code = to_ledger_code(want_network)
        want_key = normalise_token_address(want_token) if want_token else NATIVE_TOKEN_KEY

        now_ms = int(__import__("time").time() * 1000)
        candidates = [
            entry
            for entry in self.get_order_book()
            if entry.order.get("maker") != self.identity
            and int(entry.order.get("expire") or 0) > now_ms
            and entry.order["want"]["network"] == give_network
            and entry.order["want"]["token"] == give_token
            and entry.order["give"]["network"] == want_code
            and entry.order["give"]["token"] == want_key
        ]

        # Best price first: A.give * B.want > B.give * A.want ranks A above B.
        # Cross-multiplied, so no division and no rounding. Ties break by
        # earliest received_at - price-time priority.
        import functools

        def compare(a: OrderBookEntry, b: OrderBookEntry) -> int:
            cross = int(a.order["give"]["amount"]) * int(b.order["want"]["amount"]) - int(
                b.order["give"]["amount"]
            ) * int(a.order["want"]["amount"])
            if cross > 0:
                return -1
            if cross < 0:
                return 1
            return (a.received_at > b.received_at) - (a.received_at < b.received_at)

        candidates.sort(key=functools.cmp_to_key(compare))

        if not candidates:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"no crossing liquidity available: no resting order gives "
                f"{want_code}/{want_key} for {give_network}/{give_token}.",
            )

        saw_unsigned = saw_raced = False
        for candidate in candidates:
            if candidate.sig is None:
                saw_unsigned = True
                continue

            order_give = int(candidate.order["give"]["amount"])
            order_want = int(candidate.order["want"]["amount"])

            # Round the fill DOWN to a multiple of the order's smallest
            # dust-free step, so a partial fill never leaves a fractional
            # smallest unit.
            step = order_want // math.gcd(order_give, order_want)
            capped = min(budget, order_want)
            fill_want = (capped // step) * step
            if fill_want <= 0:
                continue

            fill_give = order_give * fill_want // order_want
            min_receive = fill_give * (BPS_DENOMINATOR - max_slippage_bps) // BPS_DENOMINATOR

            try:
                response = self.fill_order(
                    SignedOrder(candidate.order, candidate.sig, candidate.order_hash),
                    fill_amount=str(fill_want),
                    min_receive=str(min_receive),
                )
            except VarnirError as exc:
                # This order was consumed between the book read and the fill -
                # the gateway's book can lag the on-ledger marker, and the live
                # matcher may settle a resting maker first. Try the next best
                # crossing maker rather than failing the whole market order. Any
                # OTHER error is real and propagates, and so does this one after
                # a lost reply: it can be OUR fill that settled the order, and
                # the next order would be a second payment.
                if exc.code != VarnirErrorCode.ALREADY_SETTLED or getattr(exc, "after_transport_failure", False):
                    raise
                saw_raced = True
                continue

            return MarketOrderResult(
                fills=[(response.get("$umid") or "", candidate.order_hash)],
                spent_give=str(fill_want),
                received_want=str(fill_give),
                unfilled_give=str(budget - fill_want),
            )

        if saw_raced:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"crossing liquidity for {want_code}/{want_key} existed, but every "
                f"fillable order was consumed before this market order could take "
                f"it - the book raced us. Retry against the refreshed book.",
            )
        if saw_unsigned:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"crossing liquidity exists for {want_code}/{want_key}, but the "
                f"gateway's book carried no maker signature for any of it, so it "
                f"cannot be filled directly.",
            )
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            f"crossing orders exist for {want_code}/{want_key}, but none can accept "
            f"a fill of {give.amount} without leaving fractional-unit dust.",
        )

    # -- the advisory reserved/available guard -------------------------------

    def _reserved_by_partition(self, held: Optional[Set[str]] = None) -> Dict[str, int]:
        """Sums THIS identity's OWN open resting orders' ``give`` amounts, per
        asset partition (ledger network code + L2 token key), exactly. The
        ``reserved`` half of the advisory reserved/available guard.

        Fund safety is enforced by Varnir.Swap regardless (it re-checks balance at
        fill); this only stops a caller stranding its own resting orders. Reads
        the public order book, so it can raise (gateway down) - every caller
        here treats that as best-effort.

        ``held`` names this identity's APPROVED orders (its ``orderHold`` keys):
        their give already left the balance at approval, so counting them here
        as well would subtract the same funds twice.
        """
        held = held or set()
        reserved: Dict[str, int] = {}
        for entry in self._get_order_book_rows():
            order = entry.get("order") if isinstance(entry, dict) else None
            if not isinstance(order, dict) or order.get("maker") != self.identity:
                continue
            order_hash = entry.get("orderHash")
            if order_hash and order_hash in held:
                continue
            give = order.get("give")
            if not isinstance(give, dict):
                continue
            amount = _safe_int(give.get("amount"))
            if amount is None:
                continue  # a malformed row is not evidence of a reservation
            key = f"{give.get('network')}:{give.get('token')}"
            reserved[key] = reserved.get(key, 0) + amount
        return reserved

    def _assert_within_available(
        self, network: str, token_key: str, amount_raw: Any, action: str
    ) -> None:
        """ADVISORY, BEST-EFFORT phantom-order guard for a debit of
        ``amount_raw`` (raw smallest units) from ``network``/``token_key``.
        Raises ``INSUFFICIENT_BALANCE`` only when it can POSITIVELY prove the
        debit would strand one of THIS identity's own open resting orders - the
        amount exceeds ``available`` (= total balance - reserved).

        Fund safety is guaranteed by the contract regardless, so this is
        deliberately conservative: any failure reading the open orders leaves the
        operation to PROCEED (logged), never hard-blocking a send when the
        gateway is flaky - unless ``strict_reserved_guard`` was set, in which
        case a fetch failure raises ``NODE_UNREACHABLE``.

        It also only reads the identity's total balance (an extra gateway read)
        when there actually IS something reserved on this partition.

        NOT PINNED: the vectors show only the book read (their identity has no
        open orders), never a refusal. ``INSUFFICIENT_BALANCE`` when the amount
        exceeds ``available``, the extra balance read, and ``strict_reserved_guard``
        are transcribed from the reference.
        """
        key = f"{network}:{token_key}"
        try:
            reserved = self._reserved_by_partition().get(key, 0)
        except Exception as error:
            if getattr(self, "strict_reserved_guard", False):
                raise VarnirError(
                    VarnirErrorCode.NODE_UNREACHABLE,
                    f"{action}: could not read open orders to check available balance, "
                    f"and strict_reserved_guard is set. {_describe(error)}",
                ) from error
            self._warn_advisory_reserved(action, error)
            return
        if reserved <= 0:
            return  # nothing committed - nothing to strand

        # There IS a reservation; now the total is needed to compute available.
        # The same read names the approved orders, whose give is already out of
        # the balance (in a hold) and so reserves nothing more.
        try:
            stream = self.get_identity_stream()
            total = _safe_int(
                ((stream.get("layer2") or {}).get(network) or {}).get(token_key, {}).get("balance", "0")
                if isinstance(stream, dict)
                else "0"
            )
            total = total if total is not None else 0
            held = held_order_hashes(stream)
            if held:
                reserved = self._reserved_by_partition(held).get(key, 0)
                if reserved <= 0:
                    return
        except Exception as error:
            self._warn_advisory_reserved(action, error)
            return  # can't compute available -> the advisory guard steps aside
        available = total - reserved if total > reserved else 0
        amount = _safe_int(amount_raw)
        if amount is not None and amount > available:
            raise VarnirError(
                VarnirErrorCode.INSUFFICIENT_BALANCE,
                f"{action}: amount {amount_raw} exceeds the available balance of {available} on "
                f"{network}/{token_key}. Your total is {total}, but {reserved} is committed to "
                "your own open resting orders, which would be left unfillable. Cancel an order or "
                "reduce the amount. (Advisory: the Varnir.Swap contract still guarantees fund "
                "safety regardless.)",
            )

    @staticmethod
    def _warn_advisory_reserved(action: str, error: BaseException) -> None:
        """Surfaces a best-effort reserved/available fetch failure without failing the operation."""
        _log.warning(
            "[varnir] %s: could not read open orders for the advisory reserved/available "
            "guard; proceeding without it (fund safety is enforced by the contract). %s",
            action,
            _describe(error),
        )

    # -- order proposals: approval and hold (treasury trading design 5.14) ------
    # An order that needs a second key's approval - a treasury identity's
    # non-owner key over `requiresTreasury`, or a key over its own `coSignOver` -
    # is raised on the ledger with Varnir.Swap `proposeOrder`. A different key
    # with stake 80 or more approves it with `approveOrder`, which moves the
    # whole give out of the balance into a hold on this identity's own stream;
    # the gateways then book it and it settles from the hold.

    def place_order(
        self,
        *,
        give: OrderLeg,
        want: OrderLeg,
        expire_ms: int,
        salt: Optional[str] = None,
    ) -> SignedOrder:
        """Sign an order and place it: posted to every gateway's book when it can
        trade on this key's own signature (a :class:`PlacedOrder`), or raised for
        approval (:meth:`propose_order`, an :class:`AwaitingApprovalOrder`) when
        it needs a second key's - in the same way :meth:`send` returns a proposal
        for a held transfer. Check ``status``. Whether approval is needed is read
        from this identity's state and this key's policy; the contract stays the
        authority.

        When this client judged that no approval was needed but the gateways
        refuse the order with ``APPROVAL_REQUIRED`` (state changed between the
        read and the post), it raises THAT signed order for approval once. The
        same when one gateway asked for approval and another did not answer: the
        proposal names the same order, so it settles once whatever that one
        booked.

        NOT PINNED (the vectors stop at the reads): whether approval is needed,
        the posted / awaiting-approval results and the ``TREASURY_GATED``
        fallback.
        """
        if self._order_needs_approval_for(give):
            return self.propose_order(give=give, want=want, expire_ms=expire_ms, salt=salt)
        signed = self.create_order(give=give, want=want, expire_ms=expire_ms, salt=salt)
        try:
            self.post_order(signed)
        except VarnirError as error:
            if error.code == VarnirErrorCode.TREASURY_GATED:
                return self._submit_order_proposal(signed)
            refusal = error.__cause__
            if not isinstance(refusal, VarnirError) or refusal.code != VarnirErrorCode.TREASURY_GATED:
                raise
            try:
                return self._submit_order_proposal(signed)
            except VarnirError as proposal:
                if proposal.code == VarnirErrorCode.OUTCOME_UNKNOWN:
                    raise
            # A refused proposal does not settle whether the order is on a book.
            raise
        return PlacedOrder(order=signed.order, sig=signed.sig, order_hash=signed.order_hash)

    def _order_needs_approval_for(self, give: OrderLeg) -> bool:
        """Whether this key's order giving ``give`` needs a second key's approval
        (:func:`varnir.order_proposals.order_needs_approval`)."""
        leg = self._resolve_asset_leg(give, "order give")
        private_key = self._require_key("place_order")
        own_wire = on_wire_public_key(public_key_for_private_key(private_key))
        keys = self.list_ledger_keys()
        stream = self.get_identity_stream()
        own = next((k for k in keys if same_public_key(k.public_key, own_wire)), None)
        if own is None:
            return False
        return order_needs_approval(
            stream if isinstance(stream, dict) else None,
            {"stake": own.stake, "policy": own.policy},
            leg,
        )

    def propose_order(
        self,
        *,
        give: OrderLeg,
        want: OrderLeg,
        expire_ms: int,
        salt: Optional[str] = None,
    ) -> AwaitingApprovalOrder:
        """Raise an order for approval (Varnir.Swap ``proposeOrder``): sign it as
        :meth:`create_order` does and record it on the ledger as a proposal.
        Moves and holds nothing. The order's ``expire_ms`` must be at most 7
        days away; the proposal itself can be approved for 24 hours."""
        self._require_swap_contract("propose_order")
        return self._submit_order_proposal(
            self.create_order(give=give, want=want, expire_ms=expire_ms, salt=salt)
        )

    def _submit_order_proposal(self, signed: SignedOrder) -> AwaitingApprovalOrder:
        """Submits Varnir.Swap ``proposeOrder`` for an order this client has
        already signed."""
        swap_contract = self._require_swap_contract("propose_order")
        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "proposeOrder",
            # The proposing key signs both the order and this transaction; the
            # contract requires the two to be the same key.
            "$i": {"maker": {"$stream": self.identity, "order": signed.order, "sig": signed.sig}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)
        umid = response.get("$umid")
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the order proposal but returned no transaction id to track it by.",
            )
        reply = next(
            (
                r
                for r in (response.get("$responses") or [])
                if isinstance(r, dict) and isinstance(r.get("proposal"), str)
            ),
            None,
        )
        new_streams = (response.get("$streams") or {}).get("new") or []
        proposal = (reply or {}).get("proposal") or (
            new_streams[0].get("id") if new_streams and isinstance(new_streams[0], dict) else None
        )
        if not proposal:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                f"Order proposal {umid} COMMITTED, but the ledger named no proposal stream. Do NOT "
                "resend: check list_pending_order_approvals() once the gateways catch up.",
                committed_umid=umid,
            )
        expires_at = (reply or {}).get("expiresAt")
        return AwaitingApprovalOrder(
            order=signed.order,
            sig=signed.sig,
            order_hash=signed.order_hash,
            proposal=proposal,
            umid=umid,
            expires_at=expires_at if isinstance(expires_at, str) else None,
        )

    def get_order_proposal(self, proposal_id: str) -> Optional[OrderProposal]:
        """An order proposal by its stream id, or ``None`` when that stream is
        not one."""
        return order_proposal_from_doc(proposal_id, self._read_stream_doc_raw(proposal_id))

    def list_pending_order_approvals(self) -> List[PendingOrderApproval]:
        """Order proposals on this identity waiting for an approving key. Read off
        the identity's own ``pendingOrderApprovals`` and checked against each
        proposal stream, so one already approved or voided is not reported."""
        stream = self.get_identity_stream()
        pending = stream.get("pendingOrderApprovals") if isinstance(stream, dict) else None
        out: List[PendingOrderApproval] = []
        for proposal_id, summary in (pending.items() if isinstance(pending, dict) else []):
            try:
                proposal = self.get_order_proposal(proposal_id)
            except Exception:
                proposal = None
            if proposal is None or proposal.approved or proposal.voided:
                continue
            summary = summary if isinstance(summary, dict) else {}
            give = summary.get("give") if isinstance(summary.get("give"), dict) else None
            want = summary.get("want") if isinstance(summary.get("want"), dict) else None
            expire = _safe_number(proposal.order.get("expire"))
            out.append(
                PendingOrderApproval(
                    id=proposal_id,
                    order_hash=proposal.order_hash,
                    give=give or proposal.order.get("give"),
                    want=want or proposal.order.get("want"),
                    expire=expire,
                    proposed_by=proposal.proposed_by,
                    at=proposal.at,
                    expires_at=proposal.expires_at,
                    is_expired=proposal.is_expired,
                )
            )
        return out

    def approve_order(self, proposal_id: str) -> Dict[str, str]:
        """Approve an order proposal (Varnir.Swap ``approveOrder``). This moves the
        order's whole give from the balance into a hold on this identity's stream
        and lets the gateways book it. Needs a key with stake 80 or more that is
        not read-only or off-ledger and did not raise the proposal, and the
        transaction is signed by that one key alone. Checked here first; the
        contract is the enforcement. Returns ``{"proposal", "orderHash",
        "umid"}``.

        NOT PINNED: the client-side refusals (``ALREADY_SETTLED``, ``EXPIRED``,
        ``NOT_OWNER``, ``TREASURY_GATED``) are transcribed from the reference."""
        import time

        swap_contract = self._require_swap_contract("approve_order")
        proposal = self.get_order_proposal(proposal_id)
        if proposal is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"{proposal_id} is not an order proposal on this network."
            )
        if proposal.approved:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Order proposal {proposal_id} was already approved by {proposal.approved_by}.",
            )
        if proposal.voided:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Order proposal {proposal_id} was voided by {proposal.voided_by} and cannot be approved.",
            )
        if proposal.is_expired:
            if is_instant_past(proposal.expires_at, int(time.time() * 1000)):
                tail = f" at {proposal.expires_at}" if proposal.expires_at else ""
                message = (
                    f"Order proposal {proposal_id} can no longer be approved: its approval window "
                    f"ended{tail}. Void it, or raise it again."
                )
            else:
                message = (
                    f"Order proposal {proposal_id} can no longer be approved: the order itself has "
                    "expired. Void it."
                )
            raise VarnirError(VarnirErrorCode.EXPIRED, message)
        from ._keys import _has_treasury_authority, _key_hash_hex, role_of

        private_key = self._require_key("approve_order")
        own_wire = on_wire_public_key(public_key_for_private_key(private_key))
        own_key = next(
            (k for k in self.list_ledger_keys() if same_public_key(k.public_key, own_wire)), None
        )
        if not _has_treasury_authority(own_key) or own_key.is_expired:
            if own_key is None:
                who = "is not attached to this identity at all"
            else:
                tail = " and has expired" if own_key.is_expired else ""
                who = f"has role '{role_of(own_key)}' at stake {own_key.stake}{tail}"
            raise VarnirError(
                VarnirErrorCode.NOT_OWNER,
                f"This key cannot approve order proposal {proposal_id}: approving needs a live key "
                f"with stake >= 80 that is not read-only or off-ledger, and this key {who}.",
            )
        if proposal.proposed_by and proposal.proposed_by == _key_hash_hex(own_wire):
            raise VarnirError(
                VarnirErrorCode.TREASURY_GATED,
                f"Cannot verify your own proposal: {proposal_id} was raised by this same key. "
                "Approve it with a different key.",
            )
        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "approveOrder",
            "$i": {"maker": {"$stream": self.identity}},
            # The terms are re-read by the contract from this stream; nothing
            # about them is sent.
            "$o": {"proposal": {"$stream": proposal_id}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)
        umid = response.get("$umid")
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the approval but returned no transaction id to track it by.",
            )
        return {"proposal": proposal_id, "orderHash": proposal.order_hash, "umid": umid}

    def void_order_proposal(self, proposal_id: str) -> Dict[str, str]:
        """Retire an unapproved order proposal (Varnir.Swap ``voidOrder``). Open to
        the key that raised it, or any key with stake 80 or more that is not
        read-only or off-ledger; allowed after it expires. Moves nothing. An
        approved order is cancelled with :meth:`cancel_order` instead. Returns
        ``{"proposal", "umid"}``."""
        swap_contract = self._require_swap_contract("void_order_proposal")
        proposal = self.get_order_proposal(proposal_id)
        if proposal is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"{proposal_id} is not an order proposal on this network."
            )
        if proposal.approved:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Order proposal {proposal_id} was already approved. Cancel the order with "
                f"cancel_order('{proposal.order_hash}') instead.",
            )
        if proposal.voided:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Order proposal {proposal_id} was already voided by {proposal.voided_by}.",
            )
        from ._keys import _has_treasury_authority, _key_hash_hex, role_of

        private_key = self._require_key("void_order_proposal")
        own_wire = on_wire_public_key(public_key_for_private_key(private_key))
        is_proposer = bool(proposal.proposed_by) and proposal.proposed_by == _key_hash_hex(own_wire)
        own_key = next(
            (k for k in self.list_ledger_keys() if same_public_key(k.public_key, own_wire)), None
        )
        read_or_offledger = own_key is not None and role_of(own_key) in ("readonly", "offledger")
        if read_or_offledger or (not is_proposer and not _has_treasury_authority(own_key)):
            who = (
                f"has role '{role_of(own_key)}' at stake {own_key.stake}"
                if own_key is not None
                else "is not attached to this identity at all"
            )
            raise VarnirError(
                VarnirErrorCode.NOT_OWNER,
                f"This key cannot void order proposal {proposal_id}: voiding needs the key that "
                f"raised it or a key with stake >= 80, never a read-only or off-ledger key, and "
                f"this key {who}.",
            )
        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "voidOrder",
            "$i": {"maker": {"$stream": self.identity}},
            "$o": {"proposal": {"$stream": proposal_id}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)
        umid = response.get("$umid")
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the void but returned no transaction id to track it by.",
            )
        return {"proposal": proposal_id, "umid": umid}

    def release_order_hold(self, order_hash: str, owner: Optional[str] = None) -> Dict[str, str]:
        """Return an approved order's hold to its owner's balance (Varnir.Swap
        ``release``), once the order can no longer settle: closed, expired, its
        proposing key gone, or moved by social recovery. Permissionless - this
        client only submits it, and the contract credits nobody but ``owner``
        (this identity by default). The gateways sweep these themselves; this is
        for not waiting on them. Returns ``{"umid"}``."""
        swap_contract = self._require_swap_contract("release_order_hold")
        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "release",
            "$i": {"submitter": {"$stream": self.identity}},
            "$o": {"owner": {"$stream": owner or self.identity, "orderHash": order_hash}},
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity)
        umid = response.get("$umid")
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the release but returned no transaction id to track it by.",
            )
        return {"umid": umid}

    # -- direct swaps ------------------------------------------------------

    def build_swap(self, *, maker: SwapLeg, taker: SwapLeg) -> SwapTx:
        """Build a direct, co-signed swap between two identities.

        Both legs settle in one transaction or neither does. Unlike an order,
        nothing rests: both parties are expected to be live, and both sign the
        same transaction before it is submitted.

        Because both assets are L2 balances on the same ledger, the two legs may
        be on DIFFERENT chains - Tron USDT one way and Sepolia ETH the other is
        the same operation twice, not a bridge.
        """
        swap_contract = self._require_swap_contract("build_swap")

        if not maker.identity or not taker.identity:
            raise VarnirError(VarnirErrorCode.VALIDATION, "a swap leg is missing an identity.")
        if maker.identity == taker.identity:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "a swap needs two different identities (maker and taker cannot be "
                "the same).",
            )

        maker_input = {"$stream": maker.identity, **self._resolve_asset_leg(maker, "swap maker")}
        taker_input = {"$stream": taker.identity, **self._resolve_asset_leg(taker, "swap taker")}
        # Advisory phantom-order guard on the maker leg, but only when the maker
        # is THIS identity (reserved is computed for this identity's own resting
        # orders) - if a taker builds the swap, the maker leg is not theirs to
        # gate. Best-effort - see _assert_within_available.
        if maker.identity == self.identity:
            self._assert_within_available(
                maker_input["network"], maker_input["token"], maker_input["amount"], "buildSwap"
            )
        tx = {
            "$contract": contract_ref(swap_contract),
            "$namespace": self.config.namespace,
            "$entry": "swap",
            "$i": {"maker": maker_input, "taker": taker_input},
        }
        # Time-bound the co-signed tx: the maker's leg cannot rest indefinitely
        # while waiting for the other signature.
        stamp_expiry(tx)
        return SwapTx(tx)

    def sign_swap(self, tx: SwapTx) -> SwapTx:
        """Add this client's signature to a swap.

        Each party signs on their own client, over the **same** bytes.
        """
        tx.sigs[self.identity] = sign_payload(tx.canonical(), self._require_key("sign_swap"))
        return tx

    def submit_swap(self, tx: SwapTx) -> Dict[str, Any]:
        """Submit a swap both parties have signed.

        Sends whatever signatures the swap carries, as the reference does: the
        ledger is the authority and refuses one that lacks a party's signature.
        """
        from activeledger import canonical_json

        from .transport import send_to_any_node

        return send_to_any_node(self.config.ledger_nodes, canonical_json(tx.envelope()))
