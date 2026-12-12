"""The new-recipient withdrawal hold, on the client (the new-recipient hold design).

The ``holdrelease`` / ``holdcancel`` / ``holdconfig`` / ``holdlearn`` entries of
Varnir.CryptoTransfer, signed by this identity: ``$i.owner`` first, the
acted-on hold stream on ``$o.hold``, ``$r`` last, like ``void``. The contract is
inert until its kill switch is on. Ported from ``varnir-client.ts``; the pure
parsing lives in :mod:`varnir.withdrawal_hold`.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from .config import contract_ref
from .errors import VarnirError, VarnirErrorCode
from .keys import compute_identity, on_wire_public_key, same_public_key
from .signing import public_key_for_private_key
from .transactions import stamp_expiry
from .withdrawal_hold import (
    HOLD_DISABLE_DELAY_MS,
    HOLD_LEARN_BATCH,
    HOLD_MS,
    TransferHold,
    WithdrawalHoldSetting,
    held_invoice_wallet,
    hold_from_responses,
    hold_kind_of_doc,
    is_plausible_hold_code,
    normalise_hold_code,
    parse_instant_ms,
    parse_transfer_hold,
    read_withdrawal_hold_setting,
)

__all__ = [
    "HoldsMixin",
    "SpeedUpResult",
    "WithdrawalHoldChange",
    "LearnedAddresses",
]

_HEX64_ANY_CASE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class SpeedUpResult:
    """What :meth:`HoldsMixin.speed_up_transfer` did. A wrong code is not an
    error: ``released`` is ``False`` and ``attempts_left`` says how many tries
    remain."""

    umid: str
    released: bool
    attempts_left: int


@dataclass(frozen=True)
class WithdrawalHoldChange:
    """What :meth:`HoldsMixin.set_withdrawal_hold` did, and when it takes effect."""

    umid: str
    effective_at: str


@dataclass(frozen=True)
class LearnedAddresses:
    """What :meth:`HoldsMixin.learn_known_addresses` did: the umid of the last
    batch, every batch's umid, and how many new recipients were learned."""

    umid: str
    umids: List[str]
    added: int


def _iso_ms(ms: int) -> str:
    """``new Date(ms).toISOString()``."""
    when = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def _added_from_responses(responses: Any) -> Optional[int]:
    """holdlearn's ``returnToRemote`` - an ``{added: n}`` object among ``$responses``."""
    if not isinstance(responses, list):
        return None
    for r in responses:
        if isinstance(r, dict) and isinstance(r.get("added"), (int, float)) and not isinstance(r.get("added"), bool):
            return int(r["added"])
    return None


def _disable_at_from_responses(responses: Any) -> Optional[str]:
    """holdconfig's ``returnToRemote`` - ``{withdrawHold: {enabled, disableAt?}, effectiveAt}``."""
    if not isinstance(responses, list):
        return None
    for r in responses:
        if not isinstance(r, dict):
            continue
        block = r.get("withdrawHold")
        value = r.get("effectiveAt")
        if value is None and isinstance(block, dict):
            value = block.get("disableAt")
        if isinstance(value, str) and parse_instant_ms(value) is not None:
            return value
    return None


class HoldsMixin:
    """Read, cancel, speed up and configure the new-recipient hold."""

    # -- helpers -------------------------------------------------------------

    # NOT PINNED (no vector sees it; results.json passes the hold explicitly): the
    # client's memory of holds. A send that reports a hold remembers it by umid, so
    # a later `wait_for_transfer(umid)` given only the string still refuses with
    # WITHDRAWAL_HELD; `speed_up_transfer` (on release) and `cancel_held_transfer`
    # forget it.
    #
    # Bounded, for a long-running client: an entry goes when wait_for_transfer
    # sees its hold released, when the hold is cancelled through this client,
    # once it is older than a hold lasts (HOLD_MS: the hold has ended by then),
    # and oldest first past _KNOWN_HOLDS_CAP. Insertion order is age order.
    # `_known_hold_umids` maps a hold id back to its umid, so forgetting one is a
    # direct lookup.
    _KNOWN_HOLDS_CAP = 1_000

    def _remember_hold(self, umid: str, hold: TransferHold, now: Optional[float] = None) -> None:
        at = time.time() * 1000 if now is None else now
        # Lazily, from the oldest: an entry older than a hold lasts names a hold that has ended by itself.
        while self._known_holds:
            oldest, (_, oldest_at) = next(iter(self._known_holds.items()))
            if at - oldest_at < HOLD_MS:
                break
            self._forget_umid(oldest)
        self._forget_umid(umid)  # re-inserted at the end, as the newest
        self._known_holds[umid] = (hold, at)
        self._known_hold_umids[hold.id] = umid
        while len(self._known_holds) > self._KNOWN_HOLDS_CAP:
            self._forget_umid(next(iter(self._known_holds)))

    def _forget_umid(self, umid: str) -> None:
        entry = self._known_holds.pop(umid, None)
        if entry is not None and self._known_hold_umids.get(entry[0].id) == umid:
            del self._known_hold_umids[entry[0].id]

    def _forget_hold(self, hold_id: str) -> None:
        umid = self._known_hold_umids.get(hold_id)
        if umid is not None:
            self._forget_umid(umid)

    def _signs_with_owner_key(self, action: str) -> bool:
        """Whether this client's ledger key is the identity's OWNER key (stake
        100). An owner key hashes to its identity (:func:`compute_identity`),
        which answers without a read; otherwise the authority list is checked,
        for an owner key that does not hash to the id.

        NOT PINNED: the vectors only exercise the read path (their key does not
        hash to the identity)."""
        private_key = self._require_key(action)
        wire = on_wire_public_key(public_key_for_private_key(private_key))
        try:
            if compute_identity(wire) == self.identity.lower():
                return True
        except Exception:
            pass  # Not hashable as a key: fall through to the authority list.
        try:
            keys = self.list_ledger_keys()
        except Exception:
            keys = []
        own = next((k for k in keys if same_public_key(k.public_key, wire)), None)
        return own is not None and own.stake == 100

    def _submit_hold_tx(
        self, entry: str, action: str, body: Dict[str, Any], entry_tenant: Optional[str] = None
    ) -> Dict[str, Any]:
        """Signs and submits one hold entry against Varnir.CryptoTransfer as this identity.
        ``entry_tenant``: the entry writes a tenant's shard (a release naming ``$o.tenant``), so it
        enters at that tenant family's node like every tenant write."""
        tx = {
            "$contract": contract_ref(self.config.contracts["cryptoTransfer"]),
            "$namespace": self.config.namespace,
            "$entry": entry,
            **body,
        }
        stamp_expiry(tx)
        response = self._submit(tx, sig_key=self.identity, entry_label=entry_tenant)
        if not response.get("$umid"):
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                f"The ledger accepted the {action} but returned no transaction id to track it by.",
            )
        return response

    # -- reads ---------------------------------------------------------------

    def get_transfer_hold(self, hold_id: str) -> Optional[TransferHold]:
        """Reads a held payment by its hold id (``SendResult.hold.id``), or
        ``None`` when that stream carries no hold. ``state`` is ``"released"``
        once ``until`` has passed, even though the ledger's own record still says
        held."""
        doc = self._read_stream_doc_raw(hold_id)
        # The `hold` block on an `l1.presign` / `l2.hold` stream.
        if not doc or not doc.get("hold"):
            return None
        return parse_transfer_hold(doc["hold"], {"id": hold_id, "kind": hold_kind_of_doc(doc)})

    def _require_active_hold(self, hold_id: str, action: str) -> TransferHold:
        """Reads a hold for an action on it, refusing a missing or finished one
        with a typed error before anything is signed."""
        hold = self.get_transfer_hold(hold_id)
        if hold is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"{hold_id} is not a held payment on this network."
            )
        if hold.state != "held":
            what = "cancelled" if hold.state == "cancelled" else "released"
            raise VarnirError(
                VarnirErrorCode.HOLD_NOT_ACTIVE,
                f"{action}: hold {hold_id} is no longer active - it was {what}.",
            )
        return hold

    def get_withdrawal_hold_setting(self) -> WithdrawalHoldSetting:
        """This identity's new-recipient protection setting, off its own stream:
        whether it is on now, a pending turn-off, and the recipients it already
        counts as known."""
        stream = self._require_stream_doc(
            self.get_identity_stream(),
            f"get_withdrawal_hold_setting: the stream state for '{self.identity}'",
        )
        return read_withdrawal_hold_setting(stream)

    # -- writes --------------------------------------------------------------

    def speed_up_transfer(self, hold_id: str, code: str) -> SpeedUpResult:
        """Releases a held payment now, with the speed-up code from the hold
        email. Needs the identity's OWNER key (stake 100) - an agent or treasury
        key is refused (``HOLD_OWNER_KEY_REQUIRED``), so a stolen key without the
        mailbox, or the mailbox without the key, can't release it.

        A wrong code is not an error: the ledger counts it, and this returns
        ``released=False`` with the attempts left. At 0 speed-up is locked and the
        hold runs its full 24 hours (``HOLD_SPEEDUP_LOCKED`` on the next try). A
        code that is not even the right shape (16 characters, no 0/1/I/L/O) is
        refused here with ``HOLD_CODE_INVALID`` and costs no attempt.
        """
        if not is_plausible_hold_code(code):
            raise VarnirError(
                VarnirErrorCode.HOLD_CODE_INVALID,
                "That is not a speed-up code: it is 16 letters and digits (no 0, 1, I, L or O), "
                "exactly as in the hold email. Nothing was sent, so no attempt was used.",
            )
        if not self._signs_with_owner_key("speed_up_transfer"):
            raise VarnirError(
                VarnirErrorCode.HOLD_OWNER_KEY_REQUIRED,
                "Speeding up a held payment needs the identity's owner key (stake 100) as well as "
                "the code. This client signs with another key. Wait for the hold to end, or use "
                "the owner key.",
            )
        hold = self._require_active_hold(hold_id, "speed_up_transfer")
        if hold.attempts_left <= 0:
            raise VarnirError(
                VarnirErrorCode.HOLD_SPEEDUP_LOCKED,
                f"Speed-up is locked for hold {hold_id} after too many wrong codes. It will be "
                f"released at {hold.until}, or can still be cancelled.",
            )
        # A ledger hold credits its recipient on release, so the contract needs
        # that identity as an output ($o.recipient) - read off the hold stream.
        recipient: Optional[str] = None
        # Decision D3: a hold still holding the payer's tenancy fee (`tenantFee`, state "held") pays
        # it to the payer's shard on release, so the release names that shard as `$o.tenant`
        # (Varnir.CryptoTransfer holdTenantFeeVote) and enters at that tenancy's node (the parent's
        # for a sub-tenancy, read from the shard's copy).
        fee_shard: Optional[str] = None
        entry_tenant: Optional[str] = None
        if hold.kind == "l2":
            doc = self._read_stream_doc_raw(hold_id)
            tf = doc.get("tenantFee") if isinstance(doc, dict) else None
            if (
                isinstance(tf, dict)
                and tf.get("state") == "held"
                and isinstance(tf.get("shard"), str)
                and _HEX64.match(tf["shard"])
                and isinstance(tf.get("tenantId"), str)
                and _HEX64.match(tf["tenantId"])
            ):
                fee_shard = tf["shard"]
            # A held payment of an invoice (payinvoice) is released with the invoice's streams
            # as outputs ($o.wallet, $o.invoice, $o.invoiceTenant); this call does not name
            # them, so refuse before an attempt is spent.
            if held_invoice_wallet(doc):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"Hold {hold_id} is a payment of an invoice, and speed_up_transfer cannot "
                    "release one. Nothing was sent, so no attempt was used. Wait for the hold to "
                    "end, or cancel it with cancel_held_transfer.",
                )
            to = doc.get("to") if doc else None
            recipient = to if isinstance(to, str) and to else None
            if not recipient:
                raise VarnirError(
                    VarnirErrorCode.NOT_FOUND, f"Hold {hold_id} does not name its recipient."
                )
            if fee_shard is not None:
                try:
                    shard_doc = self._read_stream_doc_raw(fee_shard)
                except Exception:
                    shard_doc = None
                copy = shard_doc.get("copy") if isinstance(shard_doc, dict) else None
                parent = copy.get("parentId") if isinstance(copy, dict) else None
                entry_tenant = (
                    parent.lower()
                    if isinstance(parent, str) and _HEX64.match(parent.lower())
                    else tf["tenantId"]
                )

        response = self._submit_hold_tx(
            "holdrelease",
            "speed_up_transfer",
            {
                # The code rides on `$i.owner.code`, normalised the way
                # Varnir.Recovery normalises a guardian code (the contract
                # normalises again).
                "$i": {"owner": {"$stream": self.identity, "code": normalise_hold_code(code)}},
                # The hold stream on `$o.hold`, `{$stream}` like void's `$o.proposal`.
                "$o": (
                    {
                        "hold": {"$stream": hold_id},
                        "recipient": {"$stream": recipient},
                        **({"tenant": {"$stream": fee_shard}} if fee_shard else {}),
                    }
                    if recipient
                    else {"hold": {"$stream": hold_id}}
                ),
                "$r": {},
            },
            entry_tenant,
        )
        umid = response["$umid"]

        # The outcome from `$responses` (the contract returns `{hold}` with the
        # new state and failedAttempts, a wrong code included); otherwise read
        # the hold back.
        after = hold_from_responses(response.get("$responses"), hold.kind)
        if after is None:
            try:
                after = self.get_transfer_hold(hold_id)
            except Exception:
                after = None
        if after is not None and after.id == hold_id:
            if after.state in ("released-early", "released"):
                self._forget_hold(hold_id)
                return SpeedUpResult(umid, True, after.attempts_left)
            return SpeedUpResult(umid, False, after.attempts_left)
        # The read-back failed: the attempt is on the ledger either way. Report
        # it as not released and assume one attempt was used.
        return SpeedUpResult(umid, False, max(0, hold.attempts_left - 1))

    def cancel_held_transfer(self, hold_id: str) -> Dict[str, str]:
        """Cancels a held payment: the amount (and a native withdrawal's gas hold)
        goes back to this identity's balance and nothing is sent. Any key of the
        identity that can move funds may cancel (not a read-only or off-ledger
        key) - cancelling can only ever return money to its owner. Returns
        ``{"umid"}``.

        A held ledger payment of an invoice (``payinvoice``) reserves the
        invoice's wallet entry; the cancel then names that wallet as
        ``$o.wallet`` (read off the hold stream's ``invoice.wallet``), which the
        contract requires so the reservation is cleared. Not yet proven live."""
        self._require_key("cancel_held_transfer")
        hold = self._require_active_hold(hold_id, "cancel_held_transfer")
        outputs: Dict[str, Any] = {"hold": {"$stream": hold_id}}
        if hold.kind == "l2":
            invoice_wallet = held_invoice_wallet(self._read_stream_doc_raw(hold_id))
            if invoice_wallet:
                outputs["wallet"] = {"$stream": invoice_wallet}
        response = self._submit_hold_tx(
            "holdcancel",
            "cancel_held_transfer",
            {
                # No amount/network/token/to - a cancel carries none, like void.
                "$i": {"owner": {"$stream": self.identity}},
                # `$o.hold`, as for holdrelease, plus `$o.wallet` for a held
                # invoice payment. The refund goes to `$i.owner`.
                "$o": outputs,
                "$r": {},
            },
        )
        self._forget_hold(hold_id)
        return {"umid": response["$umid"]}

    def set_withdrawal_hold(self, enabled: bool) -> WithdrawalHoldChange:
        """Turns new-recipient protection on or off, and says when that takes
        effect. It is off until the owner turns it on. On takes effect at once,
        with any fund-authority key (and cancels a pending turn-off). Off needs
        the OWNER key and takes effect 24 hours later, with an email to the
        owner - so a stolen key can't switch it off and empty the wallet in the
        same minute. Off when it was never on is immediate.
        """
        if not isinstance(enabled, bool):
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "set_withdrawal_hold: `enabled` must be True or False."
            )
        if not enabled and not self._signs_with_owner_key("set_withdrawal_hold"):
            raise VarnirError(
                VarnirErrorCode.HOLD_OWNER_KEY_REQUIRED,
                "Turning new-recipient protection off needs the identity's owner key (stake 100). "
                "This client signs with another key.",
            )
        submitted_at = int(time.time() * 1000)
        response = self._submit_hold_tx(
            "holdconfig",
            "set_withdrawal_hold",
            {
                # `$i.owner.enabled` (a boolean; the contract refuses anything else).
                "$i": {"owner": {"$stream": self.identity, "enabled": enabled}},
                "$r": {},
            },
        )
        umid = response["$umid"]
        if enabled:
            return WithdrawalHoldChange(umid, _iso_ms(submitted_at))

        # The pending turn-off's time, from `$responses` (the contract returns
        # `{withdrawHold: {enabled, disableAt}, effectiveAt}`), else read back off
        # the identity stream, else estimated from the 24-hour delay (NOT
        # PINNED: the vectors cannot see the estimate or the submit-time clock).
        from_responses = _disable_at_from_responses(response.get("$responses"))
        if from_responses:
            return WithdrawalHoldChange(umid, from_responses)
        try:
            setting: Optional[WithdrawalHoldSetting] = self.get_withdrawal_hold_setting()
        except Exception:
            setting = None
        return WithdrawalHoldChange(
            umid,
            (setting.disable_at if setting else None)
            or _iso_ms(submitted_at + HOLD_DISABLE_DELAY_MS),
        )

    def learn_known_addresses(
        self,
        sign_stream_ids: Sequence[str],
        *,
        ledger_transfer_umids: Optional[Sequence[str]] = None,
    ) -> LearnedAddresses:
        """Teaches the protection the recipients this identity has already paid,
        so paying them again isn't held. Pass the ``l1.sign`` stream ids of past
        successful withdrawals, and optionally the umids of past ledger
        transfers (``ledger_transfer_umids``). The ledger checks each one itself -
        that it was this identity's, and that it succeeded - so a wrong or
        foreign id is skipped, never trusted. Sent in batches of 20.

        ``added`` is how many new recipients were learned.

        NOT PINNED: the validation (each id 64 hex, lower-cased, de-duplicated in
        order, at least one id in all, ``VALIDATION`` otherwise).
        """

        def clean(ids: Any, what: str) -> List[str]:
            if not isinstance(ids, (list, tuple)):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION, f"learn_known_addresses: {what} must be a list of ids."
                )
            out: List[str] = []
            for item in ids:
                if not isinstance(item, str) or not _HEX64_ANY_CASE.match(item):
                    raise VarnirError(
                        VarnirErrorCode.VALIDATION,
                        f"learn_known_addresses: {item!r} is not a 64-character hex id.",
                    )
                lower = item.lower()
                if lower not in out:
                    out.append(lower)
            return out

        signs = clean(sign_stream_ids, "sign_stream_ids")
        umids_in = clean(ledger_transfer_umids or [], "ledger_transfer_umids")
        if len(signs) + len(umids_in) == 0:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, "learn_known_addresses: pass at least one id."
            )
        self._require_key("learn_known_addresses")

        try:
            before: Optional[WithdrawalHoldSetting] = self.get_withdrawal_hold_setting()
        except Exception:
            before = None
        items = [("sign", i) for i in signs] + [("umid", i) for i in umids_in]
        umids: List[str] = []
        reported = 0
        all_reported = True
        for start in range(0, len(items), HOLD_LEARN_BATCH):
            batch = items[start : start + HOLD_LEARN_BATCH]
            batch_umids = [i for kind, i in batch if kind == "umid"]
            refs: Dict[str, str] = {}
            # `$r.sign<N>` for l1.sign streams: the contract reads every `$r`
            # label matching /^sign\d+$/, up to 20 items together with `umids`.
            for n, (_, stream_id) in enumerate([b for b in batch if b[0] == "sign"]):
                refs[f"sign{n}"] = stream_id
            owner: Dict[str, Any] = {"$stream": self.identity}
            # Past ledger transfers named by umid on `$i.owner.umids`: the
            # contract reads each `<umid>:umid` document and skips any that
            # raised a proposal or was held and not released. Absent when none.
            if batch_umids:
                owner["umids"] = batch_umids
            response = self._submit_hold_tx(
                "holdlearn", "learn_known_addresses", {"$i": {"owner": owner}, "$r": refs}
            )
            umids.append(response["$umid"])
            added_here = _added_from_responses(response.get("$responses"))
            if added_here is None:
                all_reported = False
            else:
                reported += added_here
        added = reported
        if not all_reported:
            try:
                after: Optional[WithdrawalHoldSetting] = self.get_withdrawal_hold_setting()
            except Exception:
                after = None
            added = (
                max(0, len(after.known) - len(before.known)) if before and after else reported
            )
        return LearnedAddresses(umids[-1], umids, added)
