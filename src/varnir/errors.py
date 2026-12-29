"""The error taxonomy: stable codes, ported from ``chain-client``'s ``errors.ts``.

See https://docs.varnir.site/sdk/core-contract section 6.

**The codes are the portable contract; the English strings are not.** The
ledger rejects with prose, and that prose is matched here exactly once, in one
place, so that callers in any language branch on :class:`VarnirErrorCode`
rather than on text. A caller that regex-matches a message has written code
that breaks when someone improves the wording.

**Branch order is load-bearing.** Several messages would match more than one
rule, so the first match wins by design and the sequence below is copied from
the TypeScript implementation deliberately. Reordering these is a behaviour
change, not a tidy-up - see the ordering tests.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Optional, Tuple

__all__ = [
    "VarnirErrorCode",
    "VarnirError",
    "classify_rejection_message",
    "parse_repeat_refusal",
]


class VarnirErrorCode(str, Enum):
    """Stable, translatable-free error codes. Values match TypeScript exactly."""

    INSUFFICIENT_BALANCE = "INSUFFICIENT_BALANCE"
    NOT_OWNER = "NOT_OWNER"
    ALREADY_SETTLED = "ALREADY_SETTLED"
    EXPIRED = "EXPIRED"
    TREASURY_GATED = "TREASURY_GATED"
    CONTRACT_REJECTED = "CONTRACT_REJECTED"
    NOT_FOUND = "NOT_FOUND"
    VALIDATION = "VALIDATION"
    NODE_UNREACHABLE = "NODE_UNREACHABLE"
    POLICY_PER_TX_EXCEEDED = "POLICY_PER_TX_EXCEEDED"
    POLICY_ASSET_DENIED = "POLICY_ASSET_DENIED"
    POLICY_RECIPIENT_DENIED = "POLICY_RECIPIENT_DENIED"
    POLICY_PERIOD_CAP_EXCEEDED = "POLICY_PERIOD_CAP_EXCEEDED"
    POLICY_COSIGN_REQUIRED = "POLICY_COSIGN_REQUIRED"
    SCOPE_DENIED = "SCOPE_DENIED"
    REPEAT_PAYMENT = "REPEAT_PAYMENT"
    #: An off-ledger plan cap refused a create (the gateway's ``plan_limit``
    #: body). Not retryable as-is: free up room or change plan first.
    PLAN_LIMIT = "PLAN_LIMIT"
    #: The transaction COMMITTED (``committed_umid``) but what it created could
    #: not be read back in time, so whether it moved money or is held for
    #: co-sign is not known yet. Never resend: confirm first.
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    #: A tenant-tagged transfer was refused client-side, before anything was
    #: signed: this identity holds no usable membership of the tenant (no
    #: ``tm`` record, one that is not its own, or one the tenant revoked).
    TENANT_NOT_MEMBER = "TENANT_NOT_MEMBER"
    #: No longer raised: there is no membership lease (2026-11-30). Kept for
    #: code that matches on it.
    TENANT_MEMBERSHIP_EXPIRED = "TENANT_MEMBERSHIP_EXPIRED"
    #: The tenant signs every transfer itself (signing ``live``), so only its
    #: gateway can send one.
    TENANT_NEEDS_GATEWAY = "TENANT_NEEDS_GATEWAY"
    #: The tenant master, a sub-tenant's parent or this identity's own stream
    #: could not be read from the ledger nodes with enough agreement. Never
    #: means "not a member"; nothing was signed or sent.
    TENANT_READ_FAILED = "TENANT_READ_FAILED"
    #: An OUTGOING transaction named a tombstoned identity: social recovery
    #: migrated it to a successor. ``VarnirError.new_identity`` names it.
    IDENTITY_RECOVERED = "IDENTITY_RECOVERED"
    #: The payment is held by the new-recipient protection and nothing has gone
    #: out yet. ``hold_until`` / ``hold_id`` say when and which.
    WITHDRAWAL_HELD = "WITHDRAWAL_HELD"
    #: The speed-up code is not a code at all (wrong length or characters). A
    #: well-formed WRONG code is not an error: ``speed_up_transfer`` reports
    #: ``released=False``.
    HOLD_CODE_INVALID = "HOLD_CODE_INVALID"
    #: Five wrong codes: speed-up is locked and the hold runs its full term.
    HOLD_SPEEDUP_LOCKED = "HOLD_SPEEDUP_LOCKED"
    #: Speeding a hold up, or turning the protection off, needs the identity's
    #: owner key (stake 100).
    HOLD_OWNER_KEY_REQUIRED = "HOLD_OWNER_KEY_REQUIRED"
    #: The hold is no longer ``held``: released, sped up or cancelled already.
    HOLD_NOT_ACTIVE = "HOLD_NOT_ACTIVE"
    #: The wallet-check codes, raised only as ``WalletCheckError`` subclasses
    #: (see :mod:`varnir.wallet_check`), whose ``retry`` says what to do.
    CHECK_NOT_ENABLED = "CHECK_NOT_ENABLED"
    INSUFFICIENT_CREDITS = "INSUFFICIENT_CREDITS"
    QUOTE_EXPIRED = "QUOTE_EXPIRED"
    HOLD_REJECTED = "HOLD_REJECTED"
    PRICE_TOO_HIGH = "PRICE_TOO_HIGH"
    UPLOAD_REJECTED = "UPLOAD_REJECTED"
    RATE_LIMITED = "RATE_LIMITED"
    CHARGE_PENDING = "CHARGE_PENDING"
    CHECK_UNAVAILABLE = "CHECK_UNAVAILABLE"

    def __str__(self) -> str:  # so f-strings give the wire value
        return self.value


#: Only this code is safe to retry blindly - a node did not answer, another
#: might - and only when nothing was submitted: the places that submit a write
#: pass ``retryable=False``, because a node may have committed it. Everything
#: else is either terminal or needs the caller to change something first, so
#: retrying it unchanged just repeats the rejection.
#: See core-contract section 7: a naive retry of `send()` after a throw rebuilds
#: with a fresh expiry, producing a NEW umid - which is a DOUBLE SEND, not a
#: retry.
_BLINDLY_RETRYABLE = {VarnirErrorCode.NODE_UNREACHABLE}


class VarnirError(Exception):
    """An error with a stable :class:`VarnirErrorCode`."""

    def __init__(
        self,
        code: VarnirErrorCode,
        message: str,
        *,
        policy: bool = False,
        cause: Optional[BaseException] = None,
        committed_umid: Optional[str] = None,
        hold_id: Optional[str] = None,
        hold_until: Optional[str] = None,
        plan_limit: Optional[dict] = None,
        retryable: Optional[bool] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        #: True when the ledger refused because of a key's spend policy, rather
        #: than for a balance or authority reason. Lets a caller tell "you are
        #: not allowed to move this much" from "you do not have this much".
        self.policy = policy
        #: True only when the same call may be made again without checking
        #: anything: ``NODE_UNREACHABLE`` from a read, or before anything was
        #: sent. False when a submitted write got no answer: it may have
        #: committed, and calling again signs a new transaction, which can pay
        #: twice.
        self.retryable = code in _BLINDLY_RETRYABLE if retryable is None else retryable
        self.__cause__ = cause
        #: Set only when ``code is REPEAT_PAYMENT``: the prior payment's umid
        #: and ISO time, as named in the refusal message. ``None`` otherwise.
        self.prior_umid: Optional[str] = None
        self.prior_at: Optional[str] = None
        if code == VarnirErrorCode.REPEAT_PAYMENT:
            prior = parse_repeat_refusal(message)
            if prior is not None:
                self.prior_umid, self.prior_at = prior
        #: Set only when ``code is IDENTITY_RECOVERED``: the successor identity.
        self.new_identity: Optional[str] = None
        if code == VarnirErrorCode.IDENTITY_RECOVERED:
            recovered = _IDENTITY_RECOVERED.search(message or "")
            if recovered is not None:
                self.new_identity = recovered.group(1)
        #: Set only when ``code is WITHDRAWAL_HELD``: when the hold ends, and
        #: which hold it is.
        self.hold_until: Optional[str] = None
        self.hold_id: Optional[str] = None
        if code == VarnirErrorCode.WITHDRAWAL_HELD:
            self.hold_until = hold_until or parse_held_until(message or "")
            self.hold_id = hold_id
        #: Set only when ``code is PLAN_LIMIT`` and the server's refusal body
        #: parsed (:func:`varnir.plan_limits.parse_plan_limit`): limit, planId,
        #: count, cap...
        self.plan_limit: Optional[dict] = plan_limit if code == VarnirErrorCode.PLAN_LIMIT else None
        #: The next free invoice amount (raw units), set ONLY where the SDK computed it from an agreed
        #: read of the wallet (``create_invoice`` refusing a taken amount). Never parsed from a message:
        #: node text is unauthenticated, so every wrapper and scanner error carries ``None``.
        self.next_free_amount: Optional[str] = None
        #: Set by ``create_invoice`` when the failing call had claimed a wallet: its id,
        #: so the caller can look at it and pass it as ``wallet_id`` on a retry.
        self.wallet_id: Optional[str] = None
        #: Set by ``create_invoice`` on ``ALREADY_SETTLED``: the invoice this retry token already
        #: made (read from the ledger by the entry's umid), which is paid, cancelled or expired now.
        self.invoice_id: Optional[str] = None
        #: Set only when ``code is OUTCOME_UNKNOWN``: the committed transaction.
        self.committed_umid: Optional[str] = (
            committed_umid if code == VarnirErrorCode.OUTCOME_UNKNOWN else None
        )

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"

    def __repr__(self) -> str:
        return f"VarnirError(code={self.code.value!r}, message={self.message!r})"


_PERMISSION = re.compile(r"does not have the '.*' permission")
_ALREADY = re.compile(r"already\s+(filled|settled|cancel)")
_UNKNOWN_TOKEN = re.compile(r"unknown token .* network")

#: Varnir.CryptoTransfer's repeat-guard refusal; captures the prior umid and
#: its ISO time. Matches the TypeScript reference's ``REPEAT_PAYMENT_PATTERN``
#: exactly - same groups, same case-insensitivity, unanchored.
_REPEAT_PAYMENT = re.compile(
    r"repeat payment: identical to (\S+) at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)",
    re.IGNORECASE,
)


_IDENTITY_RECOVERED = re.compile(
    r"identity recovered\s*-\s*new identity is ([0-9a-f]{64})", re.IGNORECASE
)

_WITHDRAWAL_HELD_UNTIL = re.compile(
    r"(?:withdrawal|transfer|payment)\s+held\s+until\s+"
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)",
    re.IGNORECASE,
)


def parse_held_until(message: str) -> Optional[str]:
    """The ISO instant a ``WITHDRAWAL_HELD`` refusal names, else ``None``."""
    match = _WITHDRAWAL_HELD_UNTIL.search(message or "")
    return match.group(1) if match else None


def _classify_hold_message(m: str) -> Optional[VarnirErrorCode]:
    """The new-recipient hold's refusals (lower-cased message), else ``None``."""
    if "hold_owner_key_required" in m or re.search(
        r"(speed-?up|holdrelease|release|turn\w* (?:it )?off|disabl\w*|holdconfig)"
        r"[^.]{0,60}needs? the owner key",
        m,
    ):
        return VarnirErrorCode.HOLD_OWNER_KEY_REQUIRED
    if "hold_speedup_locked" in m or re.search(r"speed-?up (?:is )?locked", m):
        return VarnirErrorCode.HOLD_SPEEDUP_LOCKED
    if (
        "hold_code_invalid" in m
        or re.search(r"invalid (?:hold|speed-?up) code", m)
        or re.search(r"(?:hold|speed-?up) code (?:is )?invalid", m)
    ):
        return VarnirErrorCode.HOLD_CODE_INVALID
    if (
        "hold_not_active" in m
        or re.search(r"hold (?:is )?not active", m)
        or re.search(r"hold (?:already|was already) (?:released|cancel)", m)
    ):
        return VarnirErrorCode.HOLD_NOT_ACTIVE
    if (
        "withdrawal_held" in m
        or _WITHDRAWAL_HELD_UNTIL.search(m)
        or re.search(r"withdrawal (?:is )?held", m)
    ):
        return VarnirErrorCode.WITHDRAWAL_HELD
    return None


def parse_repeat_refusal(message: str) -> Optional[Tuple[str, str]]:
    """``(prior_umid, prior_at)`` from a REPEAT_PAYMENT refusal, else ``None``."""
    match = _REPEAT_PAYMENT.search(message or "")
    return (match.group(1), match.group(2)) if match else None


def classify_rejection_message(message: str) -> VarnirErrorCode:
    """Map a ledger rejection string to a stable code.

    Anything unrecognised becomes :attr:`VarnirErrorCode.CONTRACT_REJECTED` -
    the honest answer, rather than a guess that sends a caller to fix the wrong
    thing.
    """
    m = (message or "").lower()

    # IDENTITY_RECOVERED: an outgoing transaction named a tombstoned identity.
    # Checked first - the phrasing is specific to it.
    if _IDENTITY_RECOVERED.search(message or ""):
        return VarnirErrorCode.IDENTITY_RECOVERED

    # REPEAT_PAYMENT: the repeat-payment guard. Its sentence contains no other
    # bucket's phrase, so it is checked first and pinned - matching the
    # TypeScript reference's ordering.
    if _REPEAT_PAYMENT.search(message or ""):
        return VarnirErrorCode.REPEAT_PAYMENT

    # The new-recipient hold. Before ALREADY_SETTLED ("hold already cancelled"
    # would land in its `already cancel` match) and before NOT_OWNER (the
    # owner-key refusal is more specific than "stake permission").
    held = _classify_hold_message(m)
    if held is not None:
        return held

    # TREASURY_GATED before ALREADY_SETTLED: 'approval mismatched' would
    # otherwise be readable as a settled state when it is an authority problem.
    if (
        "treasury" in m and "gated" in m
        or "approval mismatched" in m
        or "cannot verify your own proposal" in m
        or "verifier key cannot raise" in m
    ):
        return VarnirErrorCode.TREASURY_GATED

    if (
        "already filled" in m
        or "already fully filled" in m
        or "order already" in m
        or "approved already" in m
        # The void lifecycle: a second void, and a confirm of a voided proposal.
        # Terminal in the same way 'approved already' is.
        or "voided already" in m
        or "proposal voided" in m
        or "already signed" in m
        or "already settled" in m
        or _ALREADY.search(m)
        # onboard is idempotent: an existing stream name is a success, not a
        # failure, so it buckets as already-settled rather than rejected.
        or "stream name exists" in m
    ):
        return VarnirErrorCode.ALREADY_SETTLED

    # Note the contract's own "to low" typo - matched as written, not as meant.
    if "part-balance" in m or "balance to low" in m or "balance too low" in m:
        return VarnirErrorCode.INSUFFICIENT_BALANCE

    # Spend-policy rejections carry the code verbatim as the reject string, so
    # they are checked before the generic authority and fallback buckets.
    if "policy_per_tx_exceeded" in m:
        return VarnirErrorCode.POLICY_PER_TX_EXCEEDED
    if "policy_asset_denied" in m:
        return VarnirErrorCode.POLICY_ASSET_DENIED
    if "policy_recipient_denied" in m:
        return VarnirErrorCode.POLICY_RECIPIENT_DENIED
    if "policy_period_cap_exceeded" in m:
        return VarnirErrorCode.POLICY_PERIOD_CAP_EXCEEDED
    if "policy_cosign_required" in m:
        return VarnirErrorCode.POLICY_COSIGN_REQUIRED

    if "off-ledger key" in m:
        return VarnirErrorCode.NOT_OWNER

    if "scope_denied" in m or _PERMISSION.search(m):
        return VarnirErrorCode.SCOPE_DENIED

    # BEFORE the NOT_OWNER block, and that placement is the point. Activeledger
    # 4.8.0 rejects a lapsed AUTHORITY with 1235 "Signature Expired", distinct
    # from the 1220 "Signature Incorrect" it raises for a key that is not yours.
    # Bucketing them together would tell a caller "that is not your key" about a
    # key that IS theirs and worked yesterday - sending them to re-provision
    # when they need to re-date.
    if "signature expired" in m:
        return VarnirErrorCode.EXPIRED

    if (
        "stake permission" in m
        or "incorrect signing key" in m
        or "afx missing" in m
        or "read-only and cannot" in m
        or "no owner found" in m
        or "no contract authority" in m
        or "no authority to void" in m
        # The repeat-payment guard's override: only the stake-100 owner key
        # may set repeat:true.
        or "repeat override needs the owner key" in m
    ):
        return VarnirErrorCode.NOT_OWNER

    if (
        "has expired" in m
        or "order expired" in m
        or "proposal expired" in m
        # scanner-web's REST refusal for an authority whose `expire` is present
        # but unparseable. It is ABOUT expiry, so the generic bucket would tell
        # a caller nothing about why a key they believe is live was refused.
        or "expiry could not be read" in m
    ):
        return VarnirErrorCode.EXPIRED

    if (
        "is not a treasury proposal" in m
        or "not a proposal" in m
        or "proposal mismatched" in m
        or _UNKNOWN_TOKEN.search(m)
    ):
        return VarnirErrorCode.NOT_FOUND

    if (
        "is not in the token registry" in m
        or "is missing $stream" in m
        or "must be a decimal integer" in m
        or "decimal integer string" in m
        or "missing proposal to void" in m
        # The repeat-payment guard's own malformed-input checks.
        or "invalid repeat flag" in m
        or "invalid payment ref" in m
    ):
        return VarnirErrorCode.VALIDATION

    return VarnirErrorCode.CONTRACT_REJECTED
