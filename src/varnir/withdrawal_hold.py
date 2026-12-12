"""The new-recipient withdrawal hold: the types a hold is reported with, and the
pure parsing and key rules behind them. No I/O here - the client does the reads
and writes and calls into this.

Ported from the TypeScript SDK's ``src/withdrawal-hold.ts``; the design is
the new-recipient hold design. Every shape is the one
``Varnir.CryptoTransfer`` writes: the ``hold`` block on an ``l1.presign`` or
``l2.hold`` stream, what its ``returnToRemote`` carries, and the identity's
``withdrawHold`` setting. The contract is inert until its kill switch is turned
on; until then nothing on the ledger carries a ``hold``, so every parser here
answers ``None`` and no caller's behaviour changes.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

__all__ = [
    "TransferHold",
    "WithdrawalHoldSetting",
    "HOLD_MS",
    "HOLD_DISABLE_DELAY_MS",
    "HOLD_MAX_ATTEMPTS",
    "HOLD_LEARN_BATCH",
    "HOLD_CODE_PATTERN",
    "normalise_hold_code",
    "is_plausible_hold_code",
    "hold_key_network",
    "withdrawal_hold_key",
    "ledger_hold_key",
    "parse_transfer_hold",
    "hold_kind_of_doc",
    "held_invoice_wallet",
    "hold_from_responses",
    "read_withdrawal_hold_setting",
    "parse_instant_ms",
]

#: Hold length: the contract's HOLDMS.
HOLD_MS = 24 * 60 * 60 * 1000

#: How long turning the protection off takes: the contract's HOLDDISABLEDELAYMS.
HOLD_DISABLE_DELAY_MS = 24 * 60 * 60 * 1000

#: Wrong speed-up codes before speed-up locks: the contract's HOLDMAXATTEMPTS.
HOLD_MAX_ATTEMPTS = 5

#: Items per ``holdlearn`` transaction: the contract's HOLDLEARNMAX, counting
#: ``$r.sign<N>`` streams and ``umids`` together.
HOLD_LEARN_BATCH = 20

#: The speed-up code's shape: 16 characters from Varnir.Recovery's alphabet (no
#: 0/1/I/L/O) - the contract's HOLDCODE_PATTERN.
HOLD_CODE_PATTERN = re.compile(r"^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{16}$")

_ISO = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?"
    r"\s*(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)


def parse_instant_ms(value: Any) -> Optional[int]:
    """An ISO-8601 instant as milliseconds since the epoch, else ``None``.

    The reading of JavaScript's ``Date.parse`` for the shapes the ledger
    writes: date, date and time, a fraction of a second of any length, ``Z`` or
    a numeric offset. A value without a zone is read as UTC.
    """
    if not isinstance(value, str) or not value:
        return None
    m = _ISO.match(value.strip())
    if not m:
        return None
    year, month, day, hour, minute, second, fraction, zone = m.groups()
    try:
        when = datetime(
            int(year), int(month), int(day), int(hour or 0), int(minute or 0), int(second or 0),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    millis = int((fraction or "0").ljust(3, "0")[:3])
    offset = 0
    if zone and zone.upper() != "Z":
        digits = zone.replace(":", "")
        sign = -1 if digits[0] == "-" else 1
        offset = sign * (int(digits[1:3]) * 60 + int(digits[3:5])) * 60
    return (int(when.timestamp()) - offset) * 1000 + millis


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True)
class TransferHold:
    """A payment the ledger accepted and debited, but is holding for 24 hours
    because it is this identity's first payment to that recipient.

    * ``id`` - the hold's own stream id: the ``l1.presign`` for a withdrawal,
      the ``l2.hold`` for a ledger transfer. What :meth:`speed_up_transfer` and
      :meth:`cancel_held_transfer` take.
    * ``until`` - ISO instant the hold ends by itself, on the ledger's
      consensus clock.
    * ``state`` - ``"held"`` (cancel or speed-up still possible),
      ``"released-early"`` (the owner redeemed the emailed code),
      ``"released"`` (``until`` has passed; implicit on the ledger, worked out
      here from the clock) or ``"cancelled"`` (the amount went back).
    * ``emailed`` - whether the owner was emailed the cancel link and speed-up
      code: ``True`` once the gateway recorded the send, ``None`` when not known
      yet (the email goes out a few seconds after the send).
    * ``kind`` - ``"l1"`` for an on-chain withdrawal, ``"l2"`` for a transfer on
      the Varnir ledger.
    * ``attempts_left`` - wrong speed-up codes left before speed-up locks for
      good (5 in all).
    """

    id: str
    until: str
    state: str
    reason: str
    emailed: Optional[bool]
    kind: str
    attempts_left: int


@dataclass(frozen=True)
class WithdrawalHoldSetting:
    """The protection setting as read off the identity stream (``withdrawHold``).

    ``enabled`` - whether new recipients are held right now. ``disable_at`` -
    when a turn-off takes effect, while still pending, else ``None``.
    ``configured`` - whether the identity has ever written a setting (``False``
    means the default applies: off until the owner turns it on). ``known`` - the
    known-recipient keys that are settled, not a pending entry still inside its
    own hold.
    """

    enabled: bool
    disable_at: Optional[str]
    configured: bool
    known: List[str] = field(default_factory=list)


def normalise_hold_code(code: Any) -> str:
    """Upper-cased, spaces and dashes removed - the same normalisation
    Varnir.Recovery applies to a guardian code."""
    return re.sub(r"[\s-]", "", code.upper()) if isinstance(code, str) else ""


def is_plausible_hold_code(code: Any) -> bool:
    """Whether a code could possibly be right, after normalising. A code that
    fails this is never sent, so it never costs an attempt."""
    return HOLD_CODE_PATTERN.match(normalise_hold_code(code)) is not None


def hold_key_network(network: str) -> str:
    """The network half of a known-recipient key: Varnir.CryptoTransfer's own
    ``canonicalNetwork()``, copied (TRX-NILE and niles are one network). Not
    :func:`varnir.networks.to_ledger_code` - the key must match what the
    contract writes."""
    lower = str(network).lower()
    if lower in ("trx-nile", "niles"):
        return "niles"
    if lower in ("trx-shasta", "shasta"):
        return "shasta"
    return lower


def withdrawal_hold_key(network: str, address: str) -> str:
    """The ``withdrawHold.known`` key for an L1 address: ``<network>:<address>``,
    an EVM address lower-cased and anything else kept exactly (the address is
    trimmed first) - the contract's holdL1Key."""
    trimmed = str(address).strip()
    addr = trimmed.lower() if re.fullmatch(r"0x[0-9a-fA-F]{40}", trimmed) else trimmed
    return f"{hold_key_network(network)}:{addr}"


def ledger_hold_key(identity: str) -> str:
    """The ``withdrawHold.known`` key for a Varnir identity paid on the ledger -
    the contract's holdLedgerKey."""
    return f"ledger:{str(identity).lower()}"


def _iso_or_none(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value:
        return None
    return value if parse_instant_ms(value) is not None else None


def parse_transfer_hold(
    raw: Any, fallback: Optional[Dict[str, Any]] = None, now: Optional[int] = None
) -> Optional[TransferHold]:
    """Reads a raw ``hold`` block into a :class:`TransferHold`, or ``None``.

    The contract's block is ``{id, kind, reason, key, at, until, state,
    failedAttempts, ...}``. ``fallback`` supplies ``id`` and ``kind`` when the
    block omits them. ``now`` is the clock in milliseconds (default: the wall
    clock). The ledger never records "no email on file" - only that one was sent
    - so ``emailed`` is ``True`` or ``None`` here.

    Fails safe: an unknown ``state`` reads as ``held``, never as released, so a
    shape change can only make a payment look less settled than it is.
    """
    fallback = fallback or {}
    if not isinstance(raw, dict):
        return None
    until = _iso_or_none(raw.get("until"))
    if not until:
        return None
    if isinstance(raw.get("id"), str) and raw["id"]:
        hold_id = raw["id"]
    elif isinstance(raw.get("stream"), str) and raw["stream"]:
        hold_id = raw["stream"]
    else:
        hold_id = fallback.get("id")
    if not hold_id:
        return None

    now_ms = _now_ms() if now is None else now
    state_in = raw.get("state")
    if state_in in ("cancelled", "released-early", "released"):
        state = state_in
    else:
        # "released" is implicit on the ledger: the state stays "held" and the
        # consensus clock passing `until` is what lets the release through.
        state = "released" if (parse_instant_ms(until) or 0) <= now_ms else "held"

    notify = raw.get("notify") if isinstance(raw.get("notify"), dict) else None
    sent_at = notify.get("sentAt") if notify else None
    emailed = True if isinstance(sent_at, str) and sent_at else None

    failed_in = raw.get("failedAttempts")
    failed = (
        failed_in
        if isinstance(failed_in, (int, float)) and not isinstance(failed_in, bool)
        and failed_in == failed_in and abs(failed_in) != float("inf")
        else 0
    )
    kind = raw.get("kind") if raw.get("kind") in ("l1", "l2") else (fallback.get("kind") or "l1")
    return TransferHold(
        id=hold_id,
        until=until,
        state=state,
        reason="new-address",
        emailed=emailed,
        kind=kind,
        attempts_left=max(0, HOLD_MAX_ATTEMPTS - max(0, int(failed // 1))),
    )


def hold_kind_of_doc(doc: Dict[str, Any]) -> str:
    """Which kind of hold a stream document is: an ``l1.presign`` carries the
    withdrawal's ``toAddress`` / ``wallet`` / ``preSignedStream``; an ``l2.hold``
    carries none of them. The contract also writes ``hold.kind``, which
    :func:`parse_transfer_hold` prefers over this."""
    for key in ("toAddress", "wallet", "preSignedStream"):
        if isinstance(doc.get(key), str):
            return "l1"
    return "l2"


def held_invoice_wallet(doc: Any) -> Optional[str]:
    """The invoice wallet a held ledger payment of an invoice reserves, or None
    for any other hold. A held ``payinvoice`` (Varnir.CryptoTransfer) records
    ``invoice: {id, wallet, key, tenantId}`` on its ``l2.hold`` stream, and the
    contract refuses a cancel or release of that hold unless it names this
    wallet as ``$o.wallet``. Ported from ``heldInvoiceWallet`` in
    ``withdrawal-hold.ts``."""
    if not isinstance(doc, dict):
        return None
    invoice = doc.get("invoice")
    if not isinstance(invoice, dict):
        return None
    wallet = invoice.get("wallet")
    return wallet if isinstance(wallet, str) and wallet else None


def hold_from_responses(
    responses: Any, kind: str, now: Optional[int] = None
) -> Optional[TransferHold]:
    """The hold a transaction's ``$responses`` report, if any.

    What the contract returns: a held withdrawal's ``{hex, layer2, hold}``, a
    held transfer's ``[{id, partitions}, {id: holdId, hold}]``, and ``{hold}``
    from holdrelease (a wrong code too, with its ``failedAttempts``) and
    holdcancel. So this looks one level into each response, and into arrays, for
    an object with a ``hold`` block; the block always carries its own ``id``.
    Without one, the caller falls back to reading the streams the transaction
    created.
    """
    if not isinstance(responses, list):
        return None

    def visit(value: Any, depth: int) -> Optional[TransferHold]:
        if not isinstance(value, (dict, list)) or depth > 2:
            return None
        if isinstance(value, list):
            for item in value:
                found = visit(item, depth + 1)
                if found:
                    return found
            return None
        block = value.get("hold")
        if isinstance(block, (dict, list)) and block:
            rid = value.get("id")
            parsed = parse_transfer_hold(
                block, {"id": rid if isinstance(rid, str) else None, "kind": kind}, now
            )
            if parsed:
                return parsed
        return None

    for response in responses:
        found = visit(response, 0)
        if found:
            return found
    return None


def read_withdrawal_hold_setting(stream: Any, now: Optional[int] = None) -> WithdrawalHoldSetting:
    """Reads ``withdrawHold`` off an identity stream document.

    The contract stores ``withdrawHold: {enabled, disableAt?, known}``. A
    turn-off is written as ``{enabled: false, disableAt}`` and applies only from
    ``disableAt``: still in the future -> on now, off from then; passed, or
    ``enabled: false`` with no ``disableAt`` -> off. Turning it on writes
    ``{enabled: true}`` and drops ``disableAt``. Off until turned on: an absent
    block, or one without ``enabled: true`` (holdlearn alone writes one), reads
    as off.
    """
    now_ms = _now_ms() if now is None else now
    block = stream.get("withdrawHold") if isinstance(stream, dict) else None
    block = block if isinstance(block, dict) else None
    known: List[str] = []
    known_map = block.get("known") if block and isinstance(block.get("known"), dict) else {}
    for key, entry in known_map.items():
        until = _iso_or_none(entry.get("until")) if isinstance(entry, dict) else None
        # A pending entry becomes known only once its own hold has run out.
        if not until or (parse_instant_ms(until) or 0) <= now_ms:
            known.append(key)
    if block is None:
        return WithdrawalHoldSetting(False, None, False, known)
    disable_at = _iso_or_none(block.get("disableAt"))
    if disable_at:
        pending = (parse_instant_ms(disable_at) or 0) > now_ms
        return WithdrawalHoldSetting(pending, disable_at if pending else None, True, known)
    return WithdrawalHoldSetting(block.get("enabled") is True, None, True, known)
