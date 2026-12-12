"""Approved exchange orders (treasury trading design, sections 5 and 5.14):
what the client reads off the ledger for them. Pure functions, so they are
testable without a network.

Ported from the TypeScript SDK's ``src/order-proposals.ts``. An order that
needs a second key's approval is raised with Varnir.Swap ``proposeOrder``,
approved with ``approveOrder`` (which moves the order's whole give out of the
balance into ``orderHold[orderHash]`` on the identity's own stream), and then
settles from that hold.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set

__all__ = [
    "OrderProposal",
    "PendingOrderApproval",
    "is_instant_past",
    "order_proposal_from_doc",
    "order_needs_approval",
    "held_by_partition",
    "held_order_hashes",
]


@dataclass(frozen=True)
class OrderProposal:
    """An order proposal, read off its own ``swap.order-proposal`` stream - the
    authority on its terms.

    ``is_expired`` is whether it can no longer be approved: past ``expires_at``
    (a missing one reads as expired, as Varnir.Swap reads it) or past
    ``order["expire"]``.
    """

    #: The proposal's stream id - what ``approve_order`` / ``void_order_proposal`` take.
    id: str
    #: The identity the order is for.
    identity: str
    #: The order the proposal carries: the same signed shape ``create_order`` makes.
    order: Dict[str, Any]
    #: The order signature, by the proposing key.
    sig: str
    order_hash: str
    #: The hash of the key that raised it. The approver must be a different key.
    proposed_by: Optional[str]
    at: Optional[str]
    expires_at: Optional[str]
    is_expired: bool
    approved: Optional[str]
    approved_at: Optional[str]
    approved_by: Optional[str]
    voided: Optional[str]
    voided_at: Optional[str]
    voided_by: Optional[str]


@dataclass(frozen=True)
class PendingOrderApproval:
    """An order proposal waiting for an approving key, as summarised on the
    identity's own stream."""

    id: str
    order_hash: str
    give: Dict[str, Any]
    want: Dict[str, Any]
    #: The order's own expiry, ms since epoch.
    expire: Optional[int]
    proposed_by: Optional[str]
    at: Optional[str]
    expires_at: Optional[str]
    is_expired: bool


def _str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _now_ms() -> int:
    return int(time.time() * 1000)


def is_instant_past(at: Optional[str], now: int) -> bool:
    """Fail-closed, as the contract reads it: a missing or unreadable instant is
    already past."""
    from .withdrawal_hold import parse_instant_ms

    if not at:
        return True
    ms = parse_instant_ms(at)
    return ms is None or now >= ms


def _number(value: Any) -> Optional[float]:
    """``Number(value)`` for the shapes an order's ``expire`` takes, else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def order_proposal_from_doc(
    stream_id: str, raw: Optional[Dict[str, Any]], now: Optional[int] = None
) -> Optional[OrderProposal]:
    """An order proposal from its stream document, or ``None`` when the document
    is not one (``kind: "swap-order"``)."""
    if (
        not isinstance(raw, dict)
        or raw.get("kind") != "swap-order"
        or not isinstance(raw.get("order"), dict)
    ):
        return None
    now_ms = _now_ms() if now is None else now
    expires_at = _str(raw.get("expiresAt"))
    order = raw["order"]
    order_expire = _number(order.get("expire"))
    return OrderProposal(
        id=stream_id,
        identity=_str(raw.get("identity")) or "",
        order=order,
        sig=_str(raw.get("sig")) or "",
        order_hash=_str(raw.get("orderHash")) or "",
        proposed_by=_str(raw.get("proposedBy")),
        at=_str(raw.get("at")),
        expires_at=expires_at,
        is_expired=is_instant_past(expires_at, now_ms)
        or not (order_expire is not None and order_expire > now_ms),
        approved=_str(raw.get("approved")),
        approved_at=_str(raw.get("approvedAt")),
        approved_by=_str(raw.get("approvedBy")),
        voided=_str(raw.get("voided")),
        voided_at=_str(raw.get("voidedAt")),
        voided_by=_str(raw.get("voidedBy")),
    )


def _big(value: Any) -> Optional[int]:
    """``BigInt(value)`` for a decimal-integer string or int, else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip() or "0", 10)
        except ValueError:
            return None
    return None


def order_needs_approval(
    state: Optional[Dict[str, Any]], key: Dict[str, Any], give: Dict[str, Any]
) -> bool:
    """Whether an order giving ``give`` needs a second key's approval before it
    can trade - Varnir.Swap's rule (spec 5.9), as far as the client can judge it
    from the identity's state and the signing key:

    * a treasury identity (``hasTreasury``) and a non-owner key (``stake``
      below 100), with the WHOLE give over ``requiresTreasury`` (a string, or
      keyed ``<network>.<token>``; ``"-1"`` never, ``"0"`` or missing always);
      or
    * the key's own ``coSignOver`` (``key["policy"]``), per asset first and then
      the top-level value, armed at 0 and above, exceeded by the give.

    The contract stays the authority; this decides whether to propose.
    """
    amount = int(give["amount"])
    state = state if isinstance(state, dict) else {}
    if state.get("hasTreasury") and key["stake"] < 100:
        req = state.get("requiresTreasury")
        if isinstance(req, str):
            minimum = req
        else:
            found = req.get(f"{give['network']}.{give['token']}") if isinstance(req, dict) else None
            minimum = found if found is not None else "0"
        if minimum != "-1":
            threshold = _big(minimum)
            if threshold is None or threshold == 0 or threshold < amount:
                return True
    policy = key.get("policy")
    if policy:
        rule: Optional[Dict[str, Any]] = None
        rules = policy.get("rules") or {}
        for rule_key in rules:
            sep = rule_key.find(":")
            if (
                rule_key[:sep].lower() == give["network"].lower()
                and rule_key[sep + 1 :].lower() == give["token"].lower()
            ):
                rule = rules[rule_key]
                break
        if rule and rule.get("coSignOver") is not None:
            co_sign_over = rule["coSignOver"]
        else:
            co_sign_over = policy.get("coSignOver")
        if co_sign_over is not None:
            threshold = _big(co_sign_over)
            # An unreadable threshold is the contract's to judge.
            if threshold is not None and threshold >= 0 and amount > threshold:
                return True
    return False


def held_by_partition(state: Optional[Dict[str, Any]]) -> Dict[str, int]:
    """What an identity's approved orders hold, per partition key
    (``<network>:<token>``), raw units. Empty for a recovered identity
    (``recoveredTo`` set): recovery copies its state, holds included, to the new
    identity, which is where they count."""
    held: Dict[str, int] = {}
    if not isinstance(state, dict):
        return held
    recovered = state.get("recoveredTo")
    if isinstance(recovered, str) and recovered:
        return held
    order_hold = state.get("orderHold")
    for hold in order_hold.values() if isinstance(order_hold, dict) else []:
        if not isinstance(hold, dict) or not isinstance(hold.get("network"), str):
            continue
        token = hold["token"] if isinstance(hold.get("token"), str) and hold["token"] else "#native"
        raw_amount = hold.get("amount")
        amount = _big(raw_amount if isinstance(raw_amount, (str, int)) else str(raw_amount))
        if amount is None:
            continue
        key = f"{hold['network']}:{token}"
        held[key] = held.get(key, 0) + amount
    return held


def held_order_hashes(state: Optional[Dict[str, Any]]) -> Set[str]:
    """The order hashes an identity holds funds for - its approved orders, which
    ``reserved`` must not count again."""
    order_hold = state.get("orderHold") if isinstance(state, dict) else None
    return set(order_hold) if isinstance(order_hold, dict) else set()
