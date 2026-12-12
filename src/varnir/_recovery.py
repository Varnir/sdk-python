"""Social recovery with guardian identities (Varnir.Recovery, scheme ``identity-v1``) on the client.

Port of the VarnirClient recovery methods in the TypeScript SDK's ``src/varnir-client.ts``; the pure inputs live in
:mod:`varnir.social_recovery`. The contract (``Varnir.Recovery``) is the source of truth.
Every request goes straight to the ledger nodes and every read comes from them (never a gateway), so recovery keeps
working without Varnir's gateways. Each request body is byte-identical to the TypeScript client's (shared vectors
``tests/vectors/recovery-guardian.json``).

Not phrase recovery (:mod:`varnir.recovery` derives a key from a 12-word phrase); this is the on-ledger guardian flow.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence

from . import node_read
from .config import NetworkConfig, contract_ref, network_config
from .errors import VarnirError, VarnirErrorCode
from .keys import key_type_of, on_wire_public_key
from .node_read import DEFAULT_NODE_READ_TIMEOUT, read_streams_from_nodes
from .signing import public_key_for_private_key, sign_payload
from .social_recovery import (
    RECOVERY_SCHEME,
    effective_recovery_config,
    is_recovery_configured,
    recovery_acknowledge_input,
    recovery_approve_input,
    recovery_bond_input,
    recovery_cancel_input,
    recovery_disable_input,
    recovery_epoch_of,
    recovery_expire_input,
    recovery_finalize_input,
    recovery_release_bond_input,
    recovery_setup_input,
    recovery_start_input,
    recovery_tx_body,
    recovery_update_input,
)
from .transactions import LEDGER_TX_TTL_MS
from .transport import send_to_any_node

__all__ = ["RecoveryMixin", "RecoveryIds", "RecoverySession", "recovery_ids"]

_IDENTITY_STREAM_NAME = "identity"
_RECOVERY_RECORD_STREAM_NAME = "recovery"


def _now_ms() -> int:
    """The clock every recovery statement and ``$expire`` is stamped from (tests pin it)."""
    return int(time.time() * 1000)


@dataclass(frozen=True)
class RecoveryIds:
    """The recovery record id and the new identity id a public key would get."""

    record_id: str
    new_identity: str


@dataclass(frozen=True)
class RecoverySession:
    """What :meth:`RecoveryMixin.start_recovery` returns: the session ``client`` (its identity is ``record_id``), the
    record id, the identity the recovery would migrate to and the start transaction's umid."""

    client: Any
    record_id: str
    new_identity: str
    umid: str


def recovery_ids(public_key: str) -> RecoveryIds:
    """The recovery record id and the new identity id a given public key would get, computed locally - no
    transaction, no network call. Mirrors the contract's ``newActivityStream("recovery", publicKey)`` and
    ``sha256(publicKey + "identity")`` exactly."""
    wire = on_wire_public_key(public_key)
    return RecoveryIds(
        record_id=hashlib.sha256((wire + _RECOVERY_RECORD_STREAM_NAME).encode("utf-8")).hexdigest(),
        new_identity=hashlib.sha256((wire + _IDENTITY_STREAM_NAME).encode("utf-8")).hexdigest(),
    )


def _recovery_contract(config: NetworkConfig, action: str) -> str:
    contract = config.contracts.get("recovery")
    if not contract:
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            f"{action} needs the Varnir.Recovery contract id, which this network's config does not "
            "carry. Pass it as contracts={'recovery': ...} to network_config().",
        )
    return contract


def _as_record(record_id: str, doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A recovery record of the current contract (``{**state, "id"}``), or None for anything else (a missing stream,
    an emailed-code record, no target)."""
    if (
        not isinstance(doc, dict)
        or doc.get("scheme") != RECOVERY_SCHEME
        or not isinstance(doc.get("target"), str)
        or doc["target"] == ""
        or not isinstance(doc.get("guardians"), list)
    ):
        return None
    state = {k: v for k, v in doc.items() if k not in ("_id", "_rev")}
    return {**state, "id": record_id}


class RecoveryMixin:
    """The owner's side (setup, update, disable, cancel), the guardian's (acknowledge, approve), the payer's
    (bond, release), the session's (finalize, expire) and the reads of social recovery."""

    def _require_recovery_contract(self, action: str) -> str:
        return _recovery_contract(self.config, action)

    def _send_recovery_tx(self, action: str, entry: str, i: Dict[str, Any], o: Optional[Dict[str, Any]] = None) -> str:
        """Signs a Varnir.Recovery transaction with this client's key, keyed by this identity, and sends it to the
        ledger nodes as ``{$tx, $sigs}``. ``$expire`` sits in the drill's field order (recovery_tx_body)."""
        contract = contract_ref(self._require_recovery_contract(action))
        self._require_key(action)
        tx = recovery_tx_body(contract, self.config.namespace, entry, i, o, _now_ms() + LEDGER_TX_TTL_MS)
        response = self._submit(tx, sig_key=self.identity)
        umid = response.get("$umid") if isinstance(response, dict) else None
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                f"The ledger accepted the {action} but returned no transaction id to track it by.",
            )
        return umid

    def _recovery_quorum(self) -> int:
        """Agreeing ledger nodes a recovery read needs: at least 2, never the gateway fallback. Only
        ``allow_single_node_recovery_reads`` (a private dev/test ledger) lowers it to ``node_read_quorum``. One lying
        node cannot set the epoch a guardian signs, the record fields, the config version, the acknowledgements, the
        active recovery or the bond in force."""
        if getattr(self, "allow_single_node_recovery_reads", False):
            return self.node_read_quorum
        return max(self.node_read_quorum, 2)

    def _read_recovery_stream(self, action: str, stream_id: str) -> Optional[Dict[str, Any]]:
        """One stream's state from ``_recovery_quorum`` agreeing ledger nodes, or None when they agree it does not
        exist. Raises a retryable ``NODE_UNREACHABLE`` when the nodes cannot be read or do not agree (nothing has been
        signed or sent), and ``VALIDATION`` when fewer nodes are configured than the agreement needs."""
        need = self._recovery_quorum()
        have = len(self.config.ledger_nodes)
        if have < need:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"{action}: give at least {need} ledger nodes (recovery reads need {need} agreeing nodes; "
                f"allow_single_node_recovery_reads=True is only for a private dev/test ledger). Got {have}.",
            )
        r = read_streams_from_nodes(self.config.ledger_nodes, [stream_id], quorum=need)[stream_id]
        if r.ok:
            return r.doc
        raise VarnirError(
            VarnirErrorCode.NODE_UNREACHABLE,
            f"{action} could not read {stream_id} from {need} agreeing ledger nodes, so nothing was sent: {r.reason}",
        )

    def _require_recovery_record(self, action: str, record_id: str) -> Dict[str, Any]:
        record = _as_record(record_id, self._read_recovery_stream(action, record_id))
        if record is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"{action}: {record_id} is not a guardian-key recovery record on the ledger."
            )
        return record

    def _require_own_recovery(self, action: str) -> Dict[str, Any]:
        record = _as_record(self.identity, self._read_recovery_stream(action, self.identity))
        if record is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"No recovery record found for {self.identity} - was this client built from start_recovery?",
            )
        return record

    # ── the owner ────────────────────────────────────────────────────────────

    def setup_recovery(self, *, guardians: Sequence[str], threshold: int) -> str:
        """Turns social recovery on for this identity, at once: 3 to 10 guardian identity ids and a threshold from 2
        to the guardian count minus 1. Signed with this identity's owner key. Refused by the contract when recovery is
        already set up (use :meth:`update_recovery`) or a recovery is active. Each guardian should then
        :meth:`acknowledge_guardian`; a wallet shows the identity as protected only once ``threshold`` of them have
        (:func:`varnir.social_recovery.is_recovery_protected`). Returns the umid."""
        return self._send_recovery_tx("setupRecovery", "setup", recovery_setup_input(self.identity, guardians, threshold))

    def update_recovery(
        self, *, guardians: Optional[Sequence[str]] = None, threshold: Optional[int] = None, revert: bool = False
    ) -> str:
        """Stages a new guardian set, applied 48 hours later (``pending``), or drops a staged change with
        ``revert=True``. The new version needs fresh acknowledgements. Refused while a recovery is active."""
        return self._send_recovery_tx(
            "updateRecovery", "update", recovery_update_input(self.identity, guardians, threshold, revert=revert)
        )

    def disable_recovery(self) -> str:
        """Stages turning recovery off, applied 48 hours later. Refused while a recovery is active."""
        return self._send_recovery_tx("disableRecovery", "disable", recovery_disable_input(self.identity))

    def cancel_recovery(self, record_id: str) -> str:
        """The owner's veto: cancels this identity's active recovery at any point while it is open, during the 48-hour
        wait too. The bond is burnt. Needs this identity's single live owner key."""
        c = recovery_cancel_input(self.identity, record_id)
        return self._send_recovery_tx("cancelRecovery", "cancel", c["i"], c["o"])

    # ── a guardian ───────────────────────────────────────────────────────────

    def acknowledge_guardian(
        self, owner: str, *, expected_version: Optional[int] = None, expected_setup_umid: Optional[str] = None
    ) -> str:
        """As a guardian of ``owner``: "I agree to guard this identity at its current guardian list". Reads the owner's
        configuration in force from the ledger nodes and signs its version and the umid of the setup or update that
        made it. ``NOT_FOUND`` when ``owner`` has no guardian configuration, ``VALIDATION`` when this identity is not
        one of its guardians. ``expected_version`` / ``expected_setup_umid`` (give both): the version a person was
        shown; a list that changed since is refused (``VALIDATION``) rather than acknowledged unseen."""
        if (expected_version is None) != (expected_setup_umid is None):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "acknowledge_guardian: give expected_version and expected_setup_umid together, or neither.",
            )
        doc = self._read_recovery_stream("acknowledgeGuardian", owner)
        block = doc.get("recovery") if isinstance(doc, dict) else None
        config = effective_recovery_config(block if isinstance(block, dict) else None, _now_ms())
        if not is_recovery_configured(config) or not isinstance(config.get("setupUmid"), str):
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"acknowledgeGuardian: {owner} has no guardian configuration on the ledger."
            )
        if self.identity not in config["guardians"]:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, f"acknowledgeGuardian: {self.identity} is not a guardian of {owner}."
            )
        if expected_version is not None and (
            expected_version != config.get("version") or expected_setup_umid != config["setupUmid"]
        ):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"acknowledgeGuardian: {owner}'s guardian list changed since it was shown (now version "
                f"{config.get('version')}); nothing was sent. Review it again.",
            )
        a = recovery_acknowledge_input(self.identity, owner, config["version"], config["setupUmid"])
        return self._send_recovery_tx("acknowledgeGuardian", "acknowledge", a["i"], a["o"])

    def approve_recovery(self, record_id: str) -> str:
        """As a guardian (this identity): approves recovery ``record_id``. Reads the record from the ledger nodes and
        signs a statement naming the record, the hash of its new key, the target, the carried keys and this guardian's
        epoch (its withdraw count on the record); the statement expires 50 minutes after signing. Only approve after
        checking the new key's fingerprint with the person by phone or in person."""
        record = self._require_recovery_record("approveRecovery", record_id)
        if self.identity not in record["guardians"]:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, f"approveRecovery: {self.identity} is not a guardian of recovery {record_id}."
            )
        new_key = record.get("newKey") if isinstance(record.get("newKey"), dict) else {}
        carry = record.get("carryKeys")
        a = recovery_approve_input(
            guardian=self.identity,
            record=record_id,
            new_public_key=new_key.get("public"),
            target=record["target"],
            carry_keys=carry if isinstance(carry, list) else [],
            epoch=recovery_epoch_of(record, self.identity),
            now=_now_ms(),
        )
        return self._send_recovery_tx("approveRecovery", "approve", a["i"], a["o"])

    # ── the payer ────────────────────────────────────────────────────────────

    def get_recovery_bond(self) -> Optional[int]:
        """The bond in force (credits) from Varnir.Recovery's contract data, read from every configured ledger node:
        the answer MORE THAN HALF of them give (an amount, or "none set"). None means more than half agree no amount is
        set (recovery not open on this network). When no answer has that majority it raises a retryable
        ``NODE_UNREACHABLE``; one node's answer is never enough on its own."""
        data_id = f"{self._require_recovery_contract('getRecoveryBond')}:data"
        body = json.dumps({"$streams": [data_id]}, separators=(",", ":")).encode("utf-8")
        nodes = list(self.config.ledger_nodes)
        replies = node_read._ask_all(nodes, body, DEFAULT_NODE_READ_TIMEOUT) if nodes else []
        votes: Dict[Optional[int], int] = {}
        order = []
        for reply in replies:
            if isinstance(reply, str):
                continue
            doc = next((d for d in reply if isinstance(d, dict) and d.get("_id") == data_id), None)
            data = doc.get("data") if isinstance(doc, dict) else None
            n = data.get("bondCredits") if isinstance(data, dict) else None
            answer = int(n) if not isinstance(n, bool) and (isinstance(n, int) or (isinstance(n, float) and n.is_integer())) else None
            if answer not in votes:
                order.append(answer)
            votes[answer] = votes.get(answer, 0) + 1
        for answer in order:
            if votes[answer] * 2 > len(nodes):
                return answer
        raise VarnirError(
            VarnirErrorCode.NODE_UNREACHABLE,
            f"getRecoveryBond: no answer from more than half of the {len(nodes)} ledger nodes "
            f"({json.dumps([[a, votes[a]] for a in order], separators=(',', ':'))}).",
        )

    def bond_recovery(self, *, new_public_key: str, target: str, credits: Optional[int] = None) -> str:
        """As the PAYER (this identity, a hub identity holding the credits): holds the bond for a recovery of
        ``target`` by the key ``new_public_key`` (the hold is bound to its hash). ``credits`` defaults to the bond in
        force (:meth:`get_recovery_bond`). The hold lasts one hour; :meth:`start_recovery` naming this payer takes it.
        The whole bond is lost if the owner cancels or the recovery expires; 90% comes back to the recovered account
        if it completes."""
        if credits is None:
            in_force = self.get_recovery_bond()
            if in_force is None:
                raise VarnirError(
                    VarnirErrorCode.NOT_FOUND,
                    "bondRecovery: no recovery bond amount is set on this network, so nothing was sent.",
                )
            credits = in_force
        wire = on_wire_public_key(new_public_key)
        return self._send_recovery_tx(
            "bondRecovery", "bond", recovery_bond_input(self.identity, wire, target, credits, _now_ms())
        )

    def release_recovery_bond(self) -> str:
        """As the payer: gives an untaken bond hold back to this identity's credits."""
        return self._send_recovery_tx("releaseRecoveryBond", "releaseBond", recovery_release_bond_input(self.identity))

    # ── the recovery session ─────────────────────────────────────────────────

    @staticmethod
    def recovery_ids(public_key: str) -> RecoveryIds:
        """See :func:`varnir.recovery_ids`."""
        return recovery_ids(public_key)

    @classmethod
    def start_recovery(
        cls,
        *,
        private_key: str,
        target: str,
        payer: str,
        carry_keys: Optional[Sequence[str]] = None,
        network: str = "testnet",
        config: Optional[NetworkConfig] = None,
    ) -> RecoverySession:
        """Starts a recovery of ``target`` with a brand-new key (``private_key``), self-signed (``$selfsign``), taking
        the bond the ``payer`` identity holds for this key (:meth:`bond_recovery`, first). Never onboard the recovery
        key: the contract refuses a key that already has an identity. Returns a :class:`RecoverySession` whose
        ``client``'s identity IS the record, the one :meth:`finalize_recovery` and :meth:`expire_recovery` are called
        from.

        ``carry_keys`` names non-owner keys of ``target`` (their ``hash``, from :meth:`list_ledger_keys`) to keep on
        the recovered identity; every co-sign (stake-80) key and the treasury key must be included."""
        resolved = config or network_config(network)
        public_key = public_key_for_private_key(private_key)
        wire = on_wire_public_key(public_key)
        ids = recovery_ids(public_key)
        contract = _recovery_contract(resolved, "startRecovery")
        s = recovery_start_input(wire, key_type_of(public_key), target, payer, list(carry_keys or []))
        tx = recovery_tx_body(contract_ref(contract), resolved.namespace, "start", s["i"], s["o"], _now_ms() + LEDGER_TX_TTL_MS)
        from activeledger import canonical_json

        # Nothing on the ledger vouches for this key yet, so the transaction carries the public key inline and signs
        # for itself, as onboard does. Field order as the reference: $selfsign, $tx, $sigs.
        signature = sign_payload(canonical_json(tx), private_key)
        response = send_to_any_node(resolved.ledger_nodes, canonical_json({"$selfsign": True, "$tx": tx, "$sigs": {"otk": signature}}))
        umid = response.get("$umid") if isinstance(response, dict) else None
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the recovery start but returned no transaction id to track it by.",
            )
        client = cls(identity=ids.record_id, config=resolved, private_key=private_key)
        return RecoverySession(client, ids.record_id, ids.new_identity, umid)

    def finalize_recovery(self) -> str:
        """Completes the recovery once the 48-hour wait (the record's ``finalAt``) has passed: the account moves to the
        new identity derived from the new key, which also gets 90% of the bond, and the old identity is tombstoned.
        Called on the client :meth:`start_recovery` returned. Work then continues from ``new_identity``."""
        record = self._require_own_recovery("finalizeRecovery")
        f = recovery_finalize_input(self.identity, record["target"])
        return self._send_recovery_tx("finalizeRecovery", "finalize", f["i"], f["o"])

    def expire_recovery(self) -> str:
        """Closes this recovery as expired once its 7-day session has passed without enough approvals. The bond is
        burnt. Called on the session client."""
        record = self._require_own_recovery("expireRecovery")
        e = recovery_expire_input(self.identity, record["target"])
        return self._send_recovery_tx("expireRecovery", "expire", e["i"], e["o"])

    # ── reads ────────────────────────────────────────────────────────────────

    def get_recovery_config(self, identity: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """The ``recovery`` block on an identity's state, as stored
        (:func:`varnir.social_recovery.effective_recovery_config` applies a due staged change), read from 2 agreeing
        ledger nodes. Defaults to this client's own identity. None means the nodes agree there is none. A read that
        failed or on which the nodes disagree RAISES a retryable ``NODE_UNREACHABLE``: "could not read" is never
        reported as "no recovery", so an owner cannot miss an active recovery."""
        doc = self._read_recovery_stream("getRecoveryConfig", identity or self.identity)
        block = doc.get("recovery") if isinstance(doc, dict) else None
        return block if isinstance(block, dict) else None

    def get_recovery(self, record_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """A recovery record (``{**state, "id"}``) from 2 agreeing ledger nodes. None means the nodes agree
        ``record_id`` is not a guardian-key recovery record. A read that failed or on which the nodes disagree RAISES a
        retryable ``NODE_UNREACHABLE``, never None. Defaults to this client's own identity, the record id for a client
        built by :meth:`start_recovery`."""
        rid = record_id or self.identity
        return _as_record(rid, self._read_recovery_stream("getRecovery", rid))
