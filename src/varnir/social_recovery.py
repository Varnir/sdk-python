"""Social recovery with guardian identities (Varnir.Recovery, scheme ``identity-v1``): the transaction inputs, the
signed guardian statements, the effective-config rule and the plain reasons for the contract's refusals.

Port of the TypeScript SDK's ``src/recovery.ts``; shared vectors ``tests/vectors/recovery-guardian.json`` (format:
``tests/vectors/README-recovery.md``). The contract, ``Varnir.Recovery``, is the source of
truth for every entry, field and refusal. Every input built here serialises (``canonical_json``, key order kept) to
exactly the bytes the TypeScript client and the live drill send.

Pure: no network, no signing. :class:`varnir.VarnirClient` signs and sends what these build. Not to be confused with
:mod:`varnir.recovery`, which derives a key from a 12-word phrase.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .errors import VarnirError, VarnirErrorCode

__all__ = [
    "RECOVERY_SCHEME",
    "RECOVERY_DOMAINS",
    "RECOVERY_MIN_GUARDIANS",
    "RECOVERY_MAX_GUARDIANS",
    "RECOVERY_MIN_THRESHOLD",
    "RECOVERY_STATEMENT_WINDOW_MS",
    "RECOVERY_STATEMENT_TTL_MS",
    "RECOVERY_BOND_HOLD_MS",
    "RECOVERY_WAIT_MS",
    "RECOVERY_BOND_REFUND_PERCENT",
    "RECOVERY_BOND_MIN_CREDITS",
    "RECOVERY_BOND_MAX_CREDITS",
    "RECOVERY_REFUSALS",
    "recovery_refusal",
    "recovery_sha256",
    "recovery_carry_keys_hash",
    "recovery_setup_input",
    "recovery_update_input",
    "recovery_disable_input",
    "recovery_acknowledge_input",
    "recovery_bond_input",
    "recovery_release_bond_input",
    "recovery_start_input",
    "recovery_approve_input",
    "recovery_cancel_input",
    "recovery_finalize_input",
    "recovery_expire_input",
    "recovery_tx_body",
    "is_recovery_configured",
    "effective_recovery_config",
    "acknowledged_guardians",
    "is_recovery_protected",
    "recovery_epoch_of",
    "recovery_bond_split",
]

#: The only configuration scheme the contract accepts: guardians are Varnir identity ids.
RECOVERY_SCHEME = "identity-v1"

#: Domain tags of the signed statements, as the contract's DOMAIN_* constants.
RECOVERY_DOMAINS: Dict[str, str] = {
    "approve": "varnir.recovery.approve.v1",
    "withdraw": "varnir.recovery.withdraw.v1",
    "acknowledge": "varnir.recovery.acknowledge.v1",
    "bond": "varnir.recovery.bond.v1",
}

#: At least 3 guardians, at most 10, threshold from 2 to the guardian count minus 1.
RECOVERY_MIN_GUARDIANS = 3
RECOVERY_MAX_GUARDIANS = 10
RECOVERY_MIN_THRESHOLD = 2
#: A signed approve or withdraw statement's ``expiresAt`` must be at most this far ahead of the ledger's clock.
RECOVERY_STATEMENT_WINDOW_MS = 60 * 60 * 1000
#: What this client signs: 50 minutes, comfortably inside the window so node clock skew does not refuse it.
RECOVERY_STATEMENT_TTL_MS = 50 * 60 * 1000
#: A bond hold lasts this long; ``start`` must take it before then.
RECOVERY_BOND_HOLD_MS = 60 * 60 * 1000
#: From the threshold being met to ``finalAt``: the owner's window to cancel.
RECOVERY_WAIT_MS = 48 * 60 * 60 * 1000
#: On a completed recovery this share of the bond is added to the recovered account; the rest is burnt.
RECOVERY_BOND_REFUND_PERCENT = 90
#: The bounds the contract puts on the bond amount (credits). The amount in force is contract data.
RECOVERY_BOND_MIN_CREDITS = 10_000
RECOVERY_BOND_MAX_CREDITS = 100_000

_ID = re.compile(r"[0-9a-f]{64}")


def _canonical(value: Any) -> str:
    from activeledger import canonical_json

    return canonical_json(value)


def _hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _iso(ms: int) -> str:
    """``new Date(ms).toISOString()``: millisecond precision, ``Z``."""
    at = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(ms))
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ms) % 1000:03d}Z"


def _parse_iso_ms(value: Any) -> Optional[int]:
    """``new Date(value).getTime()`` for an ISO time; None where JavaScript gives NaN."""
    if not isinstance(value, str):
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    delta = at - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _is_int(value: Any) -> bool:
    """JavaScript's ``Number.isInteger``."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def _truthy(value: Any) -> bool:
    """JavaScript truthiness: an object or array is always true."""
    if isinstance(value, (dict, list)):
        return True
    return bool(value)


def _js_string(value: Any) -> str:
    """``String(value)`` for a number."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _refuse(message: str) -> VarnirError:
    return VarnirError(VarnirErrorCode.VALIDATION, message)


def recovery_sha256(s: str) -> str:
    """sha256 hex of a UTF-8 string, as the contract's ``this.sha256``."""
    return _hex(s)


def recovery_carry_keys_hash(carry_keys: Sequence[str]) -> str:
    """What a guardian signs for the carried keys: sha256 of the JSON of the list, sorted (UTF-16 order, as JS)."""
    return _hex(_canonical(sorted(carry_keys, key=lambda k: k.encode("utf-16-be"))))


def _require_id(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise _refuse(f"{what} must be a Varnir identity or stream id (64 lower-case hex).")
    return value


def _guardian_set(method: str, owner: str, guardians: Any, threshold: Any) -> Dict[str, Any]:
    """The guardian set the contract accepts, checked before anything is signed (see recovery.ts guardianSet)."""
    if not isinstance(guardians, (list, tuple)) or len(guardians) < RECOVERY_MIN_GUARDIANS or len(guardians) > RECOVERY_MAX_GUARDIANS:
        raise _refuse(f"{method} needs {RECOVERY_MIN_GUARDIANS} to {RECOVERY_MAX_GUARDIANS} guardians.")
    guardians = list(guardians)
    for i, g in enumerate(guardians):
        _require_id(g, f"{method}: each guardian")
        if guardians.index(g) != i:
            raise _refuse(f"{method}: guardian {g} is listed twice.")
        if g == owner:
            raise _refuse(f"{method}: an identity cannot be its own guardian.")
    if not _is_int(threshold) or threshold < RECOVERY_MIN_THRESHOLD or threshold > len(guardians) - 1:
        raise _refuse(
            f"{method}: the threshold must be a whole number from {RECOVERY_MIN_THRESHOLD} to {len(guardians) - 1} "
            "(the guardian count minus 1)."
        )
    return {"guardians": guardians, "threshold": int(threshold)}


def _require_payer_and_target(method: str, payer: Any, target: Any) -> None:
    _require_id(target, f"{method}: the identity being recovered")
    _require_id(payer, f"{method}: the payer")
    if payer == target:
        raise _refuse(f"{method}: the payer must be a different identity from the one being recovered.")


# ── inputs, one per entry: "i" is $i, "o" is $o ──────────────────────────────


def recovery_setup_input(owner: str, guardians: Sequence[str], threshold: int) -> Dict[str, Any]:
    """``setup``, signed by the owner's single stake-100 key."""
    s = _guardian_set("setupRecovery", owner, guardians, threshold)
    return {"owner": {"$stream": owner, "scheme": RECOVERY_SCHEME, "guardians": s["guardians"], "threshold": s["threshold"]}}


def recovery_update_input(
    owner: str, guardians: Optional[Sequence[str]] = None, threshold: Optional[int] = None, *, revert: bool = False
) -> Dict[str, Any]:
    """``update``, signed by the owner: a new guardian set (applied after 48 hours), or ``revert=True`` to drop a staged
    one."""
    if revert:
        if guardians is not None or threshold is not None:
            raise _refuse("updateRecovery: a revert carries only {revert: true}.")
        return {"owner": {"$stream": owner, "revert": True}}
    s = _guardian_set("updateRecovery", owner, guardians, threshold)
    return {"owner": {"$stream": owner, "scheme": RECOVERY_SCHEME, "guardians": s["guardians"], "threshold": s["threshold"]}}


def recovery_disable_input(owner: str) -> Dict[str, Any]:
    """``disable``, signed by the owner: turns recovery off after 48 hours."""
    return {"owner": {"$stream": owner}}


def recovery_acknowledge_input(guardian: str, owner: str, config_version: int, setup_umid: str) -> Dict[str, Any]:
    """``acknowledge``, signed by the guardian: bound to the owner's config version and the umid that made it."""
    return {
        "i": {
            "guardian": {
                "$stream": guardian,
                "domain": RECOVERY_DOMAINS["acknowledge"],
                "owner": owner,
                "configVersion": config_version,
                "setupUmid": setup_umid,
            }
        },
        "o": {"owner": {"$stream": owner}},
    }


def recovery_bond_input(payer: str, new_public_key: str, target: str, credits: Any, now: int) -> Dict[str, Any]:
    """``bond``, signed by the payer: holds ``credits`` for a recovery of ``target`` by the key ``new_public_key``
    (on-wire form; the hold is bound to its sha256). ``notAfter`` is 55 minutes from ``now``."""
    _require_payer_and_target("bondRecovery", payer, target)
    if not _is_int(credits) or credits < RECOVERY_BOND_MIN_CREDITS or credits > RECOVERY_BOND_MAX_CREDITS:
        raise _refuse(
            f"bondRecovery: the bond must be a whole number of credits from {RECOVERY_BOND_MIN_CREDITS} to "
            f"{RECOVERY_BOND_MAX_CREDITS}; got {_js_string(credits)}."
        )
    if not isinstance(new_public_key, str) or new_public_key == "":
        raise _refuse("bondRecovery: give the recovery's new public key.")
    return {
        "payer": {
            "$stream": payer,
            "domain": RECOVERY_DOMAINS["bond"],
            "keyHash": _hex(new_public_key),
            "target": target,
            "credits": int(credits),
            "notAfter": int(now) + RECOVERY_BOND_HOLD_MS - 5 * 60 * 1000,
        }
    }


def recovery_release_bond_input(payer: str) -> Dict[str, Any]:
    """``releaseBond``, signed by the payer: gives an untaken bond hold back."""
    return {"payer": {"$stream": payer}}


def recovery_start_input(
    new_public_key: str, key_type: str, target: str, payer: str, carry_keys: Sequence[str] = ()
) -> Dict[str, Any]:
    """``start``, self-signed by the new key (``$selfsign``, signature under ``otk``), naming the payer whose hold it
    takes."""
    _require_payer_and_target("startRecovery", payer, target)
    return {
        "i": {"otk": {"publicKey": new_public_key, "type": key_type, "target": target, "carryKeys": list(carry_keys)}},
        "o": {"target": {"$stream": target}, "payer": {"$stream": payer}},
    }


def recovery_approve_input(
    *,
    guardian: str,
    record: str,
    new_public_key: str,
    target: str,
    epoch: int,
    now: int,
    carry_keys: Sequence[str] = (),
) -> Dict[str, Any]:
    """``approve``, signed by the guardian: ``i``/``o``, and ``body``, the hash the contract stores for this approval
    (the contract's guardian ``withdraw`` is not offered by the SDK: decision 2026-12-07, 5). ``new_public_key`` is
    the record's ``newKey.public``; ``epoch`` the guardian's withdraw count on the record (:func:`recovery_epoch_of`); the statement expires
    :data:`RECOVERY_STATEMENT_TTL_MS` after ``now``."""
    statement = {
        "$stream": guardian,
        "domain": RECOVERY_DOMAINS["approve"],
        "record": record,
        "newKey": _hex(new_public_key),
        "target": target,
        "carryKeys": recovery_carry_keys_hash(carry_keys),
        "epoch": epoch,
        "expiresAt": _iso(int(now) + RECOVERY_STATEMENT_TTL_MS),
    }
    body = _hex(
        _canonical(
            [
                guardian,
                statement["domain"],
                statement["record"],
                statement["newKey"],
                statement["target"],
                statement["carryKeys"],
                statement["epoch"],
                statement["expiresAt"],
            ]
        )
    )
    return {"i": {"guardian": statement}, "o": {"record": {"$stream": record}, "target": {"$stream": target}}, "body": body}


def recovery_cancel_input(owner: str, record: str) -> Dict[str, Any]:
    """``cancel`` (the owner's veto), signed by the target's single stake-100 key."""
    return {"i": {"owner": {"$stream": owner}}, "o": {"record": {"$stream": record}}}


def recovery_finalize_input(record: str, target: str) -> Dict[str, Any]:
    """``finalize``, signed by the new key on the record stream, once ``finalAt`` has passed."""
    return {"i": {"record": {"$stream": record}}, "o": {"target": {"$stream": target}}}


def recovery_expire_input(record: str, target: str) -> Dict[str, Any]:
    """``expire``, signed by the new key on the record stream, once a record awaiting approvals is past ``expiresAt``."""
    return {"i": {"record": {"$stream": record}}, "o": {"target": {"$stream": target}}}


def recovery_tx_body(
    contract: str, namespace: str, entry: str, i: Mapping[str, Any], o: Optional[Mapping[str, Any]], expire: int
) -> Dict[str, Any]:
    """One unsigned Varnir.Recovery transaction body, fields in the order the drill sends them. ``contract`` is
    ``<id>@<version>``."""
    tx: Dict[str, Any] = {"$namespace": namespace, "$contract": contract, "$entry": entry, "$expire": expire, "$i": i}
    if o:
        tx["$o"] = o
    return tx


# ── what the ledger stores ───────────────────────────────────────────────────


def is_recovery_configured(config: Any) -> bool:
    """Whether ``config`` (an identity's ``recovery`` block) is a guardian configuration the current contract accepts."""
    return isinstance(config, dict) and config.get("scheme") == RECOVERY_SCHEME and isinstance(config.get("guardians"), list)


def effective_recovery_config(config: Optional[Dict[str, Any]], now: int) -> Optional[Dict[str, Any]]:
    """The configuration in force at ``now`` (ms), as the contract's ``effective()`` reads it: a staged change whose
    ``effectiveAt`` has passed is applied (unless a recovery is active), starting a new version with no
    acknowledgements. An acknowledgement must name this version and its ``setupUmid``."""
    if config is None:
        return None
    pending = config.get("pending")
    if not is_recovery_configured(config) or not _truthy(pending) or _truthy(config.get("active")):
        return config
    p = pending if isinstance(pending, dict) else {}
    effective_at = _parse_iso_ms(p.get("effectiveAt"))
    if effective_at is not None and now < effective_at:
        return config
    version = config.get("version")
    base: Dict[str, Any] = {"version": (version if _truthy(version) else 0) + 1}
    if _truthy(config.get("lastClosedAt")):
        base["lastClosedAt"] = config["lastClosedAt"]
    if p.get("disable") is True:
        return base
    if not isinstance(p.get("guardians"), list) or not _is_int(p.get("threshold")):
        return {k: v for k, v in config.items() if k != "pending"}
    out = {
        **base,
        "scheme": RECOVERY_SCHEME,
        "guardians": list(p["guardians"]),
        "threshold": p["threshold"],
        "guardianCount": len(p["guardians"]),
    }
    if "umid" in p:
        out["setupUmid"] = p["umid"]
    out["acks"] = {}
    return out


def _same_number(a: Any, b: Any) -> bool:
    """JavaScript ``===`` between two JSON values, where one is a number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    return a == b and isinstance(a, (int, float)) == isinstance(b, (int, float))


def acknowledged_guardians(config: Any) -> List[str]:
    """Guardians that acknowledged the configuration's current version. A wallet shows the identity as protected only
    once at least ``threshold`` of them have."""
    if not is_recovery_configured(config):
        return []
    acks = config.get("acks")
    acks = acks if isinstance(acks, dict) else {}
    version = config.get("version")
    return [g for g in config["guardians"] if isinstance(g, str) and g in acks and _same_number(acks[g], version)]


def is_recovery_protected(config: Any) -> bool:
    """Whether at least ``threshold`` guardians acknowledged the current version."""
    if not is_recovery_configured(config):
        return False
    threshold = config.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        return False
    return len(acknowledged_guardians(config)) >= threshold


def recovery_epoch_of(record: Any, guardian: str) -> int:
    """The epoch a guardian's next approval must name: its withdraw count on the record, absent or malformed = 0."""
    withdrawals = record.get("withdrawals") if isinstance(record, dict) else None
    n = withdrawals.get(guardian) if isinstance(withdrawals, dict) else None
    return int(n) if _is_int(n) and n > 0 else 0


def recovery_bond_split(credits: int) -> Dict[str, int]:
    """How a bond of ``credits`` is split when the recovery completes: ``refund`` to the recovered account, ``burnt``."""
    refund = (int(credits) * RECOVERY_BOND_REFUND_PERCENT) // 100
    return {"refund": refund, "burnt": int(credits) - refund}


# ── the contract's refusals, in plain words ─────────────────────────────────

#: Each kind: the contract texts that identify it (a substring of the refusal) and the reason to show a person. In
#: recovery.ts RECOVERY_REFUSALS order; the first matching kind wins. Pinned by the shared vectors' ``refusalTable``.
RECOVERY_REFUSALS: Dict[str, Dict[str, Any]] = {
    "alreadySetUp": {"match": ("Recovery setup - already set up",), "reason": "Recovery is already set up on this identity. Change the guardians with an update instead."},
    "notSetUp": {"match": ("recovery is not set up",), "reason": "Recovery is not set up on this identity."},
    "emailedCodeConfig": {"match": ("emailed-code guardians are no longer supported",), "reason": "This identity still has the old email guardians, which no longer work. The owner must set up guardian identities."},
    "emailRefused": {"match": ("email fields are refused",), "reason": "Guardians are Varnir identities. An email address is never accepted."},
    "invalidGuardianSet": {
        "match": (
            "Recovery setup - between",
            "Recovery setup - each guardian",
            "Recovery setup - duplicate guardian",
            "Recovery setup - the owner cannot guard itself",
            "Recovery setup - threshold must be",
            "Recovery setup - scheme must be",
            "Recovery setup - unknown field",
        ),
        "reason": f"Choose {RECOVERY_MIN_GUARDIANS} to {RECOVERY_MAX_GUARDIANS} different guardian identities, not your own, and a threshold from {RECOVERY_MIN_THRESHOLD} to the number of guardians minus 1.",
    },
    "guardianNotEligible": {"match": ("Recovery - guardian ",), "reason": "One of the guardians cannot act as a guardian (not an ordinary identity with one owner key, recovered, frozen or a Varnir service). Choose another."},
    "guardianKey": {"match": ("a guardian signs with its single stake-100 owner key alone",), "reason": "A guardian must sign with its own owner key. Agent, scoped and co-sign keys can't."},
    "ownerKey": {"match": ("Recovery cancel - requires the identity's single live stake-100 owner key", "Recovery - requires the identity's stake-100 owner key"), "reason": "Only the identity's owner key can do this."},
    "recoveryActive": {"match": ("a recovery is already active on this identity", "refused while a recovery is active"), "reason": "A recovery is already in progress on this identity."},
    "cooldown": {"match": ("cooldown: wait 24h",), "reason": "A recovery closed less than 24 hours ago. Try again after the 24-hour cooldown."},
    "frozen": {"match": ("Identity frozen - a social recovery is in its 48h waiting period",), "reason": "This identity is frozen while a recovery is in its 48-hour wait."},
    "configChanged": {"match": ("Recovery acknowledge - the configuration is now version", "Recovery acknowledge - setupUmid does not name"), "reason": "The owner's guardian list has changed. Read it again and acknowledge the current version."},
    "alreadyAcknowledged": {"match": ("already acknowledged at this version",), "reason": "You have already acknowledged this guardian list."},
    "notGuardian": {"match": ("Recovery approve - not a guardian of this recovery", "Recovery acknowledge - not a guardian of this identity"), "reason": "This identity is not one of the guardians."},
    "noBondConfigured": {"match": ("Recovery bond - no bond amount is configured", "Recovery start - recovery is not configured (no bond amount)"), "reason": "Recovery is not open on this network yet: no bond amount is set."},
    "bondAmountChanged": {"match": ("Recovery bond - the bond in force is", "Recovery start - the payer's bond is not the"), "reason": "The bond amount has changed. Read it again; release the old hold if there is one, then bond again."},
    "bondRequestExpired": {"match": ("Recovery bond - the signed request has expired", "Recovery bond - notAfter is too far ahead"), "reason": "The bond request expired before it reached the ledger. Sign it again."},
    "bondHoldOpen": {"match": ("a bond hold is already open",), "reason": "The payer already holds a bond. Release it before holding another."},
    "bondKeyUsed": {"match": ("a recovery already took a bond for that key",), "reason": "A recovery already used a bond for this key. Make a fresh key."},
    "noBondHold": {"match": ("the payer holds no recovery bond", "Recovery releaseBond - no bond hold is open"), "reason": "The payer holds no bond. The payer must hold the bond before the recovery starts."},
    "bondMismatch": {"match": ("the payer's bond is bound to another key", "the payer's bond is bound to another target"), "reason": "The payer's bond is for another key or another identity. Release it and bond again."},
    "bondHoldExpired": {"match": ("the payer's bond hold has expired",), "reason": "The payer's bond hold has expired (it lasts one hour). Release it and bond again."},
    "payerIsTarget": {"match": ("the payer cannot be the identity being recovered",), "reason": "The payer must be a different identity from the one being recovered."},
    "memberPayer": {"match": ("the payer belongs to a tenancy; only a hub identity can pay a recovery bond",), "reason": "The payer belongs to a tenancy. Only a Varnir identity outside a tenancy can pay a recovery bond."},
    "notEnoughCredits": {"match": ("Credits - not enough credits",), "reason": "The payer does not have enough credits for the bond."},
    "keyHasIdentity": {"match": ("that key already has an identity",), "reason": "This key already has an identity. Make a fresh key for the recovery and never onboard it."},
    "carryKeys": {"match": ("Recovery start - carryKeys",), "reason": "The keys to carry over are not valid: name only the identity's own non-owner keys, including every co-sign key and the treasury key."},
    "statementExpired": {"match": ("the signed statement has expired", "expiresAt is more than 1 hour ahead", "expiresAt must be an ISO time"), "reason": "The signed statement expired before it reached the ledger. Sign it again."},
    "alreadyApproved": {"match": ("Recovery approve - this guardian already approved",), "reason": "This guardian has already approved this recovery."},
    "sameSigningKey": {"match": ("that signing key already approved for another guardian",), "reason": "The same key already approved as another guardian. Each guardian must use its own key."},
    "oldEpoch": {"match": ("Recovery approve - the statement names epoch",), "reason": "This approval was signed before the guardian withdrew. Sign a new approval."},
    "statementMismatch": {
        "match": (
            "the statement names another record",
            "the statement or $o.target names another target",
            "the statement names another new key",
            "the statement names other carried keys",
            "the statement names another approval",
            "$o.owner is not the identity named in the statement",
        ),
        "reason": "The signed statement does not match the recovery on the ledger. Read the recovery again and sign afresh.",
    },
    "notAwaiting": {"match": ("the threshold is met; only the owner's cancel can stop this recovery now",), "reason": "Enough guardians have approved. Only the owner can stop this recovery now."},
    "noApproval": {"match": ("this guardian has no approval to withdraw",), "reason": "This guardian has no approval to withdraw."},
    "sessionExpired": {"match": ("session expired; submit an expire transaction",), "reason": "This recovery has passed its 7 days and can only be closed as expired."},
    "notExpired": {"match": ("Recovery expire - not expired",), "reason": "This recovery has not expired yet."},
    "notWaiting": {"match": ("Recovery finalize - record is not waiting",), "reason": "This recovery is not in its waiting period, so it cannot be completed."},
    "finalAtNotReached": {"match": ("Recovery finalize - finalAt has not been reached",), "reason": "The 48-hour wait has not ended yet."},
    "recordNotOpen": {"match": ("record is not open", "is not a guardian-key recovery record", "Recovery - not this identity's active recovery"), "reason": "This recovery is closed or is not the active recovery of that identity."},
    "removedEntry": {"match": ("was removed with the emailed codes",), "reason": "Emailed recovery codes are gone. Guardians approve with their own Varnir keys."},
}


def recovery_refusal(error: Any) -> Optional[Dict[str, str]]:
    """The plain reason for a Varnir.Recovery refusal, or None when ``error`` is not one: ``{"kind", "reason",
    "message"}``. Takes the error the client raised (a ``LedgerRejection``) or its message; the first matching kind
    wins, in :data:`RECOVERY_REFUSALS` order."""
    if isinstance(error, str):
        message = error
    elif isinstance(error, BaseException):
        message = getattr(error, "message", None) or str(error)
    else:
        message = ""
    if not message:
        return None
    for kind, r in RECOVERY_REFUSALS.items():
        if any(m in message for m in r["match"]):
            return {"kind": kind, "reason": r["reason"], "message": message}
    return None
