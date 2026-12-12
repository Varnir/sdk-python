"""THE one place a transaction's status is turned into words.

Ported from the TypeScript SDK's ``src/payout-status.ts``. Two separate ideas,
deliberately not merged: the row's ``status`` says whether the LEDGER
transaction committed; a withdrawal's ``outcome`` (Varnir.ConfirmWithdraw's
billing record) says what happened to the L1 payout: ``sent``,
``failed-on-chain`` or ``failed-before-inclusion``. A failed outcome is ALWAYS
refunded in full on the ledger, so it reads "Failed - refunded", never
"Confirmed". Pure and dependency-free.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

__all__ = [
    "PayoutStatusView",
    "payout_status",
    "payout_status_of",
    "is_payout_outcome",
    "FAILED_REFUNDED_LABEL",
    "AWAITING_REFUND_LABEL",
]

FAILED_REFUNDED_LABEL = "Failed — refunded"
AWAITING_REFUND_LABEL = "Awaiting refund"

_REFUSED = (
    "The network refused this send to the recipient address "
    "(for example, a contract that does not accept coin sends)"
)


@dataclass(frozen=True)
class PayoutStatusView:
    """``tone`` is ``pending``, ``confirmed``, ``failed``, ``held`` or
    ``cancelled``; ``detail`` is one plain sentence or ``None``; ``final`` means
    nothing about it will change any more (stop polling)."""

    tone: str
    label: str
    detail: Optional[str]
    final: bool


def is_payout_outcome(value: Any) -> bool:
    return value in ("sent", "failed-on-chain", "failed-before-inclusion")


def payout_status(
    status: str,
    outcome: Optional[str] = None,
    kind: Optional[str] = None,
    hold: Optional[str] = None,
    refund_at: Optional[str] = None,
) -> PayoutStatusView:
    """The view of one payment: ``status`` is ``pending`` / ``confirmed`` /
    ``failed``; ``outcome`` a withdrawal's L1 outcome; ``kind`` ``"withdrawal"``
    makes a bare ``failed`` read "Failed - refunded"; ``hold`` the
    new-recipient hold's state (``held`` / ``released`` / ``released-early`` /
    ``cancelled``); ``refund_at`` set when the network refused the payout at
    the gas estimate: when it is refunded, as the reader should see it."""
    if hold == "held":
        return PayoutStatusView(
            "held",
            "Held",
            "The first payment to a new recipient waits 24 hours. Nothing has been sent yet.",
            False,
        )
    if hold == "cancelled":
        return PayoutStatusView("cancelled", "Cancelled", "Cancelled while held. Nothing was sent.", True)
    if refund_at:
        if outcome in ("failed-on-chain", "failed-before-inclusion") or status == "failed":
            return PayoutStatusView(
                "failed",
                FAILED_REFUNDED_LABEL,
                f"{_REFUSED}, so the full amount was refunded to your balance and Varnir "
                "covered any network fee. Recorded on the ledger.",
                True,
            )
        if status == "confirmed" or outcome == "sent":
            return PayoutStatusView("confirmed", "Confirmed", None, True)
        return PayoutStatusView(
            "held",
            AWAITING_REFUND_LABEL,
            f"{_REFUSED}. Varnir keeps re-checking it; if it is still refused at {refund_at}, "
            "the full amount is refunded to your balance automatically.",
            False,
        )
    if outcome == "failed-on-chain":
        return PayoutStatusView(
            "failed",
            FAILED_REFUNDED_LABEL,
            "The payout was included on chain but failed. The full amount was refunded to "
            "your balance and Varnir covered the network fee. Recorded on the ledger.",
            True,
        )
    if outcome == "failed-before-inclusion":
        return PayoutStatusView(
            "failed",
            FAILED_REFUNDED_LABEL,
            "The payout never made it into a block (cancelled or expired). The full amount "
            "was refunded to your balance. Recorded on the ledger.",
            True,
        )
    if status == "failed":
        if kind == "withdrawal":
            return PayoutStatusView(
                "failed", FAILED_REFUNDED_LABEL, "The payout failed and the full amount was refunded.", True
            )
        return PayoutStatusView("failed", "Failed", None, True)
    if status == "confirmed" or outcome == "sent":
        return PayoutStatusView("confirmed", "Confirmed", None, True)
    return PayoutStatusView("pending", "Pending", None, False)


def payout_status_of(input: Dict[str, Any]) -> PayoutStatusView:
    """:func:`payout_status` from a dict shaped like the reference's
    ``PayoutStatusInput`` (``status``, ``outcome``, ``kind``, ``hold``,
    ``refundAt``)."""
    return payout_status(
        input.get("status"),
        input.get("outcome"),
        input.get("kind"),
        input.get("hold"),
        input.get("refundAt"),
    )
