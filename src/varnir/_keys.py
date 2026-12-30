"""Key management and the treasury confirm/void path.

Every guard here is **a convenience, not the enforcement**. ``Varnir.Keys`` and
``Varnir.CryptoTransfer`` re-check all of it against the consensus clock and
their own read of the authorities, and that is what actually protects an
identity. These exist so the ordinary mistakes come back naming the problem,
rather than as a ledger rejection that says something less useful - and, in two
cases, so that a transaction which would RESOLVE while changing nothing is
refused before it is signed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .errors import VarnirError, VarnirErrorCode
from .keys import compute_identity, on_wire_public_key, key_type_of, same_public_key
from .signing import public_key_for_private_key
from .transactions import key_change_tx, stamp_expiry
from .config import contract_ref
from .tenant_tag import proposal_escrow_shard

__all__ = [
    "KeyRole",
    "AssetRule",
    "SpendPolicy",
    "AddKeyOptions",
    "PendingApproval",
    "KeysMixin",
    "role_of",
]

#: The co-sign stake gate the money contracts enforce.
TREASURY_STAKE = 80

#: The legacy read-only stake. Emphatically not an owner.
READONLY_STAKE = 9000


class KeyRole(str):
    """What a key attached to an identity is allowed to do."""

    OFFLEDGER = "offledger"
    PROPOSER = "proposer"
    VERIFIER = "verifier"
    DUAL = "dual"
    READONLY = "readonly"
    OWNER = "owner"


@dataclass(frozen=True)
class AssetRule:
    """One asset's spend rule, keyed by ``"<network>:<token>"``. Raw units."""

    per_tx_max: Optional[str] = None
    period_cap: Optional[str] = None
    #: Rolling window length in ms. REQUIRED when :attr:`period_cap` is set.
    window_ms: Optional[int] = None
    #: Raw units; spends over this route to co-sign. ``'-1'`` = never require.
    #:
    #: **THIS is where a co-sign threshold belongs**, not on the policy as a
    #: whole. Amounts are raw units, so a threshold only means anything next to
    #: the asset whose decimals it is denominated in: ``'1000000'`` is 1 TRX
    #: (6dp) AND 0.000000000001 ETH (18dp) at the same time.
    co_sign_over: Optional[str] = None
    recipients: Optional[List[str]] = None


@dataclass(frozen=True)
class SpendPolicy:
    """An on-ledger spend policy, enforced by the money contracts."""

    #: Per-asset caps, keyed ``"<network>:<token>"``, e.g. ``"TRX-NILE:#native"``.
    rules: Dict[str, AssetRule] = field(default_factory=dict)
    #: DEPRECATED, scale-ambiguous. Prefer :attr:`AssetRule.co_sign_over`: raw
    #: units only mean something next to the asset whose decimals they are
    #: denominated in, so one global threshold can be right for one asset at
    #: most. Retained because policies written against 0.2.0 carry it, and
    #: Varnir.CryptoTransfer still falls back to it when the matched asset rule
    #: has no ``co_sign_over`` of its own. ``'-1'`` = never require.
    co_sign_over: Optional[str] = None
    #: Recipient allowlist (identity or address). Empty / absent = no restriction.
    recipients: Optional[List[str]] = None
    #: ``True`` = only assets present in ``rules`` may be moved.
    assets_allowlisted: Optional[bool] = None
    #: The policy schema version the ledger stores; always 1.
    version: int = 1


@dataclass(frozen=True)
class AddKeyOptions:
    """Everything needed to attach an authority to an identity."""

    public_key: str
    role: str = KeyRole.PROPOSER
    #: Optional assertion: must equal the type inferred from the key.
    type: Optional[str] = None
    scopes: Optional[List[str]] = None
    #: A policy on an off-ledger key is stored but INERT - the money contracts
    #: refuse off-ledger keys any fund movement regardless of policy.
    policy: Optional[SpendPolicy] = None
    #: ``verifier`` and ``dual`` only. ``'0'`` requires approval for every send,
    #: ``'-1'`` never does. Setting it is what ARMS the control: until an
    #: identity carries a key that can confirm, a proposer's send is not
    #: diverted - it simply fails.
    approval_threshold: Optional[str] = None
    approval_thresholds: Optional[Dict[str, str]] = None
    #: An absolute ISO 8601 instant, with an explicit zone. A DEADLINE, not a
    #: TTL. ``None`` means the key never expires.
    expire: Optional[str] = None


@dataclass(frozen=True)
class PendingApproval:
    """A transfer waiting for a co-signature."""

    id: str
    umid: str
    network: Optional[str]
    token: Optional[str]
    amount: Optional[str]
    to: Optional[str]
    at: Optional[str]
    #: Read off the proposal itself, not the identity's summary.
    expires_at: Optional[str]
    #: Fails CLOSED when undated.
    is_expired: bool


def role_of(key) -> str:
    """A key's role: label first, stake bands underneath as a fail-safe.

    Authorities attached before the label scheme carry no label, so a purely
    label-driven derivation would report a legacy treasury (stake 80) or
    read-only (stake 9000) key as a plain non-signing proposer - understating
    what it can still do.
    """
    # Exact 100, never >=: the contract writes the read role at stake 9000, so
    # a >= would call every read-only key the owner.
    if key.stake == 100:
        return KeyRole.OWNER

    by_label = {
        "offledger": KeyRole.OFFLEDGER,
        "treasury": KeyRole.DUAL,
        "verifier": KeyRole.VERIFIER,
        "read": KeyRole.READONLY,
    }
    if key.label in by_label:
        return by_label[key.label]

    if key.stake >= READONLY_STAKE:
        return KeyRole.READONLY
    # An unlabelled stake-80 key really can move funds, so it is reported DUAL
    # rather than VERIFIER - without a label nothing narrows it to confirm-only.
    if key.stake >= TREASURY_STAKE:
        return KeyRole.DUAL
    return KeyRole.PROPOSER


def _has_treasury_authority(key) -> bool:
    """Whether a key could CONFIRM a treasury proposal.

    Keyed off role, not a bare stake comparison: a legacy read-only key still
    carries stake 9000 (which is >= 80), and ``Varnir.CryptoTransfer`` refuses a
    read-only or off-ledger key unconditionally BY ROLE before the confirm/void
    branches are ever reached. A stake-only check would admit exactly that key -
    which was reproduced live, as a scanner Confirm button that failed at the
    contract.
    """
    if key is None or key.stake < TREASURY_STAKE:
        return False
    return role_of(key) not in (KeyRole.READONLY, KeyRole.OFFLEDGER)


def _key_hash_hex(public_key: str) -> str:
    """The hash the ledger identifies an authority by."""
    return hashlib.sha256(public_key.encode("utf-8")).hexdigest()


def _parse_zoned(value: str) -> Optional[datetime]:
    """An instant that carries its own zone, or ``None``."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


class KeysMixin:
    """Attach, remove and re-scope authorities; confirm and void proposals."""

    def add_key(
        self,
        options: Optional[AddKeyOptions] = None,
        *,
        public_key: Optional[str] = None,
        role_input: Optional[Dict[str, Any]] = None,
        expire: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Attach an authority to this identity.

        Signed with the identity's own stake-100 key: ``Varnir.Keys`` reads
        ``$i.owner`` and requires an owner signature on it, so the owner
        authorises its own key changes and no other role can.

        Two call styles are supported. The structured one takes
        :class:`AddKeyOptions` and applies every guard below. The original
        ``public_key=`` / ``role_input=`` form is kept because it was this
        package's only signature in 0.1.0, and it passes ``role_input`` to the
        contract verbatim - which is the escape hatch for a role shape this SDK
        does not model yet.
        """
        if options is None:
            if public_key is None:
                raise TypeError("add_key needs either AddKeyOptions or public_key=")
            return self._submit_key_change(
                self._raw_role_input(public_key, role_input, expire)
            )

        return self._submit_key_change(self._role_input_from(options))

    def _raw_role_input(
        self,
        public_key: str,
        role_input: Optional[Dict[str, Any]],
        expire: Optional[str],
    ) -> Dict[str, Any]:
        add: Dict[str, Any] = {"public": public_key, "type": key_type_of(public_key)}
        if expire is not None:
            self._check_key_expire(expire, on_wire_public_key(public_key))
            add["expire"] = expire
        self._refuse_owner_key(on_wire_public_key(public_key))

        payload: Dict[str, Any] = {"add": add}
        if role_input:
            payload.update(role_input)
        return payload

    def _role_input_from(self, options: AddKeyOptions) -> Dict[str, Any]:
        if not options.public_key:
            raise VarnirError(VarnirErrorCode.VALIDATION, "add_key: a public key is required.")
        if options.role == KeyRole.OWNER:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "add_key: the owner role is the onboarding key and cannot be "
                "attached. An identity has exactly one, created when it was "
                "onboarded.",
            )

        # The authority the ledger stores carries the UNTAGGED public key and
        # its type separately, exactly like the onboard `$i` input - so a
        # post-quantum key added as an authority is verified with the right
        # primitive later.
        tag = key_type_of(options.public_key)
        wire_key = on_wire_public_key(options.public_key)

        if options.type is not None and options.type != tag:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"add_key: type {options.type!r} does not match the key's actual "
                f"type {tag!r}.",
            )

        add: Dict[str, Any] = {"public": wire_key, "type": tag}
        if options.expire is not None:
            self._check_key_expire(options.expire, wire_key)
            add["expire"] = options.expire
        self._refuse_owner_key(wire_key)

        _validate_policy(options.policy)

        payload: Dict[str, Any] = {}
        if options.role == KeyRole.OFFLEDGER:
            _refuse_threshold(options, "an offledger key")
            payload = {"add": add, "offledger": True, "scopes": options.scopes or []}
        elif options.role in (KeyRole.VERIFIER, KeyRole.DUAL):
            # ALWAYS a string: Varnir.Keys gates on the value's truthiness, so a
            # numeric 0 is silently ignored and leaves the identity ungated -
            # the exact opposite of what asking for a zero threshold means.
            payload = {"treasury": _threshold_of(options)}
            # Same stake either way - both clear the same gate to confirm. The
            # LABEL is what separates confirming from confirming-and-raising.
            if options.role == KeyRole.VERIFIER:
                payload["verifyOnly"] = True
            payload["add"] = add
        elif options.role == KeyRole.READONLY:
            _refuse_threshold(options, "a read-only key")
            payload = {"read": True, "add": add}
        elif options.role == KeyRole.PROPOSER:
            _refuse_threshold(
                options,
                "a proposer. The threshold is a property of the identity, set "
                "when a confirming key is added",
            )
            payload = {"add": add}
        else:
            raise VarnirError(
                VarnirErrorCode.VALIDATION, f"add_key: unknown role {options.role!r}."
            )

        restrictions = _restrictions_of(options)
        if restrictions is not None:
            payload["restrictions"] = restrictions
        return payload

    def _refuse_owner_key(self, wire_key: str) -> None:
        """Adding a key that is already attached REPLACES it.

        Only the owner key can sign a key change, so the key signing this one
        is the owner's too.
        """
        if compute_identity(wire_key) == self.identity or (
            self.private_key
            and same_public_key(public_key_for_private_key(self.private_key), wire_key)
        ):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "add_key: that is this identity's own stake-100 owner key. Adding "
                "it would replace it with a lesser key, and nothing could re-key "
                "the identity again.",
            )

    def _check_key_expire(self, expire: str, wire_key: str) -> None:
        """Client-side fail-fast, mirroring ``Varnir.Keys``' own check."""
        # An instant with no zone parses as the READER's local time, so two
        # nodes in different timezones would lapse the key at different moments
        # and vote differently on one signature - a consensus split on a timer,
        # not a display quirk.
        at = _parse_zoned(expire)
        if at is None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"add_key: expire {expire!r} must be an absolute ISO 8601 instant "
                f"carrying an explicit timezone ('2030-01-01T00:00:00Z'). It is "
                f"a deadline, not a TTL, and a zone-less value would be read as "
                f"each node's own local time.",
            )

        # Wall clock here, consensus clock in the contract. A key dated within
        # the gap between the two is refused by whichever notices first, which
        # is the right outcome either way - it could never sign anything.
        if at <= datetime.now(timezone.utc):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"add_key: expire {expire!r} is already in the past. A key that "
                f"expires on arrival can never sign anything.",
            )

        # The owner key. Recomputing the identity from the key is the precise
        # test for the stake-100 authority - an identity IS sha256(publicKey +
        # "identity") of its onboarding key - and needs no network read.
        if compute_identity(wire_key) == self.identity:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "add_key: that is this identity's own stake-100 owner key, which "
                "cannot be given an expiry. Re-keying is owner-signed, so once "
                "the owner key lapsed nothing could ever re-key the identity.",
            )

        # The lockout invariant: at least one authority must keep NO `expire`
        # field at all.
        try:
            keys = self.list_ledger_keys()
        except VarnirError:
            # A gateway that could not answer is not evidence of a lockout. The
            # contract makes this same check against its own authoritative read,
            # so deferring to it is safe; refusing here on a failed read would
            # break legitimate calls whenever a node is having a bad day.
            return

        # Likewise: an empty list is a read that told us nothing (every
        # onboarded identity has at least its owner authority).
        if not keys:
            return

        # An add whose key is already attached REPLACES that authority -
        # Activeledger dedupes by key hash - so the surviving authorities are
        # the only place a permanent key can come from. PERMANENT means `expire`
        # is absent entirely; a far-future expiry does not count.
        surviving = [k for k in keys if not same_public_key(k.public_key, wire_key)]
        if not any(k.expire is None for k in surviving):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"add_key: this is the only key on {self.identity!r} with no "
                f"expiry, so giving it one would leave every authority expiring "
                f"and lock the identity out on a timer. At least one key must "
                f"have no expiry at all - a far-future date does not count.",
            )

    def remove_key(self, public_key: str) -> Dict[str, Any]:
        """Remove an added key, and its restrictions, from this identity.

        The owner's own key cannot be removed, and the contract says so BY DOING
        NOTHING rather than by rejecting: ``Varnir.Keys``' remove branch only
        matches authorities with stake != 100, so passing the owner key deletes
        no authority and the transaction still RESOLVES. Without this guard
        ``remove_key`` hands back a real umid for a transaction that changed no
        state, and the caller believes the owner key is gone.
        """
        wire_key = on_wire_public_key(public_key)
        if compute_identity(wire_key) == self.identity:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "remove_key: that is this identity's own stake-100 owner key, "
                "which Varnir.Keys will not remove - the transaction would "
                "resolve without changing anything. An identity cannot remove "
                "the key that owns it.",
            )
        return self._submit_key_change({"remove": wire_key})

    def set_approval_threshold(self, threshold) -> Dict[str, Any]:
        """Change when approval is required, leaving the treasury key alone.

        ``'-1'`` is the way to suspend approval without removing the key: the
        key keeps its authority, so it can be armed again with one call rather
        than re-provisioned.

        Accepts a string, or a mapping keyed ``'<network>.<token>'`` to set it
        per asset.
        """
        if isinstance(threshold, dict):
            value: Any = {k: str(v) for k, v in threshold.items()}
        else:
            value = str(threshold)
        return self._submit_key_change({"treasury": value})

    def leave_tenant(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Clears this identity's membership record in a tenant it joined
        (``Varnir.Tenants`` ``leave``). Signed by this identity's own live
        stake-100 owner key and nothing from the tenant, so a user never needs
        the tenant's help to leave. Only this identity's own stream is an input.

        ``tenant_id`` (optional, 64 lowercase hex) names the tenant as
        ``$r.tenant`` (read-only): the ledger then refuses unless the record is
        that tenant's.

        Returns ``{"umid": <str>, "alreadyLeft": False}`` when the record was
        cleared. When the ledger answers that this identity holds no membership
        record, it returns ``{"umid": None, "alreadyLeft": True}``: that is the
        outcome of a resend after a lost reply (the first leave committed), and
        also of an identity that never joined; either way it is not a member
        now. Any other refusal raises the usual :class:`LedgerRejection` (a
        recovered identity is ``IDENTITY_RECOVERED``, a record of another tenant
        than ``tenant_id`` is ``CONTRACT_REJECTED``). Bad input and a missing
        contract id raise ``VALIDATION`` before anything is signed. A committed
        answer with no umid is ``OUTCOME_UNKNOWN``.

        Needs ``contracts["tenants"]`` (the testnet config does not carry it:
        pass ``network_config(contracts={"tenants": ...})``).

        Leaving ends the membership record only. It does not clear markets
        eligibility, and the tenant's gateway may let the identity join again.
        """
        import re

        from .transport import LedgerRejection

        if tenant_id is not None and (
            not isinstance(tenant_id, str) or not re.fullmatch(r"[0-9a-f]{64}", tenant_id)
        ):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "leave_tenant: tenant_id must be the 64-character lowercase hex id of the tenant master stream.",
            )
        if tenant_id == self.identity:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "leave_tenant: tenant_id names this identity, not a tenant master.",
            )
        contract = self.config.contracts.get("tenants")
        if not contract:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "leave_tenant needs the Varnir.Tenants contract id, which this network's config does "
                "not carry. Pass it as network_config(contracts={'tenants': ...}).",
            )
        tx = {
            "$contract": contract_ref(contract),
            "$namespace": self.config.namespace,
            "$entry": "leave",
            # The only input: the contract refuses any other $i or $o, so
            # leaving locks this identity's stream and nothing shared.
            "$i": {"owner": {"$stream": self.identity}},
            # Read-only (never locked); only when the caller names the tenant.
            "$r": {"tenant": tenant_id} if tenant_id else {},
        }
        stamp_expiry(tx)
        self._require_key("leave_tenant")
        try:
            response = self._submit(tx, sig_key=self.identity)
        except LedgerRejection as error:
            # Varnir.Tenants runLeave's exact words for "no record at all".
            if re.search(
                r"holds no membership record: there is nothing to leave", error.message
            ):
                return {"umid": None, "alreadyLeft": True}
            raise
        except VarnirError as error:
            if error.code == VarnirErrorCode.NODE_UNREACHABLE:
                # Leaving again after a leave that did land answers alreadyLeft.
                error.retryable = True
            raise
        umid = response.get("$umid")
        if not umid:
            raise VarnirError(
                VarnirErrorCode.OUTCOME_UNKNOWN,
                "The ledger accepted the leave but returned no transaction id to track it by.",
            )
        return {"umid": umid, "alreadyLeft": False}

    def _submit_key_change(self, role_input: Dict[str, Any]) -> Dict[str, Any]:
        tx = key_change_tx(
            identity=self.identity,
            role_input=role_input,
            contract=contract_ref(self.config.contracts["keys"]),
            namespace=self.config.namespace,
        )
        return self._submit(tx, sig_key=self.identity)

    # -- treasury ----------------------------------------------------------

    def list_pending_approvals(self) -> List[PendingApproval]:
        """Every proposal on this identity still waiting for a co-signature.

        The identity's summary is a list of what was raised; the proposal stream
        is the truth. A confirmation or void that landed but could not clear the
        summary would otherwise show up here forever as work to do.
        """
        stream = self.get_identity_stream()
        pending = (stream.get("pendingTreasury") or {}) if isinstance(stream, dict) else {}

        approvals: List[PendingApproval] = []
        for proposal_id, summary in pending.items():
            proposal = self.get_transfer_proposal(proposal_id)
            if proposal is None or proposal.is_settled:
                continue
            summary = summary or {}
            approvals.append(
                PendingApproval(
                    id=proposal_id,
                    umid=summary.get("umid") or "",
                    network=summary.get("network"),
                    token=summary.get("token"),
                    amount=summary.get("amount"),
                    to=summary.get("to"),
                    at=summary.get("at"),
                    # Off the proposal stream, the authority on the terms - not
                    # the identity's own summary - so this is not a second read.
                    expires_at=proposal.expires_at,
                    is_expired=proposal.is_expired,
                )
            )
        return approvals

    def confirm_transfer(self, proposal_id: str) -> Dict[str, Any]:
        """Confirm a held proposal, releasing the payment.

        **Confirming SKIPS the spending-policy check** - the policy was
        evaluated when the proposal was raised. That is why a proposal expires,
        and why an undated one is treated as already expired.
        """
        return self._resolve_proposal(proposal_id, "confirm")

    def void_transfer(self, proposal_id: str) -> Dict[str, Any]:
        """Void a held proposal, so it can never be confirmed.

        Needs either the key that raised it or a key with treasury authority.
        Single-use, the same as confirming.
        """
        return self._resolve_proposal(proposal_id, "void")

    def _resolve_proposal(self, proposal_id: str, entry: str) -> Dict[str, Any]:
        private_key = self._require_key(f"{entry}_transfer")

        proposal = self.get_transfer_proposal(proposal_id)
        if proposal is None:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND,
                f"{proposal_id} is not a treasury proposal on this network.",
            )
        if proposal.approved_by:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Proposal {proposal_id} was already confirmed by {proposal.approved_by}.",
            )
        if proposal.voided_by:
            raise VarnirError(
                VarnirErrorCode.ALREADY_SETTLED,
                f"Proposal {proposal_id} was already voided by {proposal.voided_by}. "
                f"Voiding is single-use, the same as confirming.",
            )

        # MUST use the on-wire, UNTAGGED public key: for a post-quantum key the
        # held form carries this SDK's own '<type>:<base64>' tag, but the
        # ledger's authorities and the contract's own proposedBy both work off
        # the untagged value.
        own_wire_key = on_wire_public_key(public_key_for_private_key(private_key))
        own_hash = _key_hash_hex(own_wire_key)

        own_key = next(
            (k for k in self.list_ledger_keys() if same_public_key(k.public_key, own_wire_key)),
            None,
        )
        authorised = _has_treasury_authority(own_key)
        describes = (
            f"has role {role_of(own_key)!r} at stake {own_key.stake}."
            if own_key is not None
            else "is not attached to this identity at all."
        )

        if entry == "void":
            is_proposer = bool(proposal.proposed_by) and proposal.proposed_by == own_hash
            if not is_proposer and not authorised:
                raise VarnirError(
                    VarnirErrorCode.NOT_OWNER,
                    f"This key cannot void proposal {proposal_id}: voiding needs "
                    f"either the key that raised it or a key with treasury "
                    f"authority (stake >= 80, excluding read-only and "
                    f"off-ledger), and this key {describes}",
                )
        elif not authorised:
            raise VarnirError(
                VarnirErrorCode.NOT_OWNER,
                f"This key cannot confirm proposal {proposal_id}: confirming "
                f"needs treasury authority (stake >= 80, excluding read-only and "
                f"off-ledger), and this key {describes}",
            )

        if entry == "void":
            tx = {
                "$contract": contract_ref(self.config.contracts["cryptoTransfer"]),
                "$namespace": self.config.namespace,
                "$entry": "void",
                "$i": {"owner": {"$stream": self.identity}},
                # Named on $o.proposal, NOT $o.approved - the contract branches
                # on WHICH output key carries the stream.
                "$o": {"proposal": {"$stream": proposal_id}},
                "$r": {},
            }
        else:
            # A transfer raised before the ledger stored its recipient has
            # nobody to credit; the contract refuses it in the vote with this
            # same message.
            if proposal.entry == "transfer" and proposal.recipient is None:
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"Proposal {proposal_id}: proposal predates recipient storage; "
                    f"void and resubmit.",
                )
            # A payinvoice proposal is confirmed by naming its own recipient,
            # invoice and wallet again; the ledger refuses it with this same
            # message when it recorded none of them.
            if proposal.entry == "payinvoice" and (proposal.recipient is None or proposal.invoice is None):
                raise VarnirError(
                    VarnirErrorCode.VALIDATION,
                    f"Proposal {proposal_id}: PayInvoice - the proposal does not "
                    f"record its invoice; void it and pay again.",
                )
            # The reference's shape (requests.json 'confirmTransfer.heldTransfer'):
            # $entry 'sign' and the stored terms restated on $i.owner - the
            # contract overwrites all of them from the proposal. An on-ledger
            # transfer also names its stored recipient stream on $o.to: only a
            # stream the transaction names is loaded for writing, and the
            # contract refuses any other one.
            owner: Dict[str, Any] = {"$stream": self.identity}
            for key in ("network", "token", "amount", "to"):
                if proposal.request.get(key) is not None:
                    owner[key] = proposal.request[key]
            outputs: Dict[str, Any] = {"approved": {"$stream": proposal_id}}
            escrow_shard = proposal_escrow_shard({"tenantFee": proposal.tenant_fee})
            if proposal.recipient is not None:
                outputs["to"] = {"$stream": proposal.recipient["stream"]}
            # R2: a proposal holding its tenancy fee in escrow names that shard,
            # which the confirm pays; the ledger refuses a confirm without it.
            if escrow_shard is not None:
                outputs["tenant"] = {"$stream": escrow_shard}
            # A payinvoice proposal (M-B) is paid on the ledger: no L1 wallet.
            # The confirm names the invoice and its wallet as stored and, for a
            # tenancy invoice, the creator's shard as $o.invoiceTenant, worked
            # out now from the agreed node read (the ledger re-runs every
            # invoice check at the confirm).
            if proposal.entry == "payinvoice":
                invoice = proposal.invoice or {}
                invoice_tenant = self._confirm_invoice_tenant(invoice.get("id"))
                outputs["invoice"] = {"$stream": invoice["id"]}
                outputs["wallet"] = {"$stream": invoice["wallet"]}
                if invoice_tenant:
                    outputs["invoiceTenant"] = {"$stream": invoice_tenant}
            tx = {
                "$contract": contract_ref(self.config.contracts["cryptoTransfer"]),
                "$namespace": self.config.namespace,
                "$entry": "sign",
                "$i": {"owner": owner},
                "$o": outputs,
                "$r": {},
            }
        stamp_expiry(tx)
        return self._submit(tx, sig_key=self.identity)

    def watch_pending_approvals(
        self,
        on_pending,
        *,
        interval_seconds: float = 15.0,
        should_continue=lambda: True,
        on_error=None,
    ) -> None:
        """Poll for proposals awaiting a co-signature, calling ``on_pending``.

        Polling, not a live subscription - deliberately, and the shape is the
        point. An approver is usually an automated process that can neither host
        a callback URL nor be relied on to hold a connection open, and the
        identity stream is consensus state rather than a cache, so asking it is
        the one approach that always works.

        BLOCKS the calling thread until ``should_continue()`` goes false (the
        reference returns a stop function and uses a timer; run this in a thread
        and flip ``should_continue`` to stop it). The rules are the reference's:

        1. The first poll runs immediately, not after one interval.
        2. An approval is reported at most once per watch, in the order
           returned, even if it disappears and comes back; nothing further is
           reported once ``should_continue()`` is false.
        3. Any error from the poll (or raised by ``on_pending``) goes to
           ``on_error(error)`` if given, else is swallowed. It never ends the
           watch: a gateway having a bad minute is not a reason to stop watching
           for payments awaiting approval.
        4. The next poll waits ``interval_seconds`` AFTER this one finishes, so a
           slow read never stacks polls.
        """
        import time

        seen = set()
        while should_continue():
            try:
                for approval in self.list_pending_approvals():
                    if not should_continue():
                        break
                    if approval.id in seen:
                        continue
                    seen.add(approval.id)
                    on_pending(approval)
            except Exception as error:
                if on_error is not None:
                    try:
                        on_error(error)
                    except Exception:
                        pass
            if not should_continue():
                break
            time.sleep(interval_seconds)


def _refuse_threshold(options: AddKeyOptions, what: str) -> None:
    if options.approval_threshold is None and options.approval_thresholds is None:
        return
    raise VarnirError(
        VarnirErrorCode.VALIDATION,
        f"add_key: approval_threshold applies to a key that can confirm "
        f"(verifier or dual), not {what}.",
    )


def _threshold_of(options: AddKeyOptions) -> Any:
    if options.approval_thresholds is not None:
        return {k: str(v) for k, v in options.approval_thresholds.items()}
    return options.approval_threshold if options.approval_threshold is not None else "0"


def _validate_policy(policy: Optional[SpendPolicy]) -> None:
    for asset, rule in (policy.rules if policy else {}).items():
        # `period_cap` without `window_ms` is a cap with no window to be a cap
        # OVER. The contract stores restrictions verbatim, so such a rule is
        # written on-ledger and then never rate-limits anything - a spend policy
        # that reads as enforcing and is not.
        if rule.period_cap is not None and rule.window_ms is None:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"add_key: policy rule {asset!r} sets period_cap without "
                f"window_ms. A rolling-window cap needs its window length, or "
                f"the rule is stored on-ledger and never limits anything.",
            )


def _restrictions_of(options: AddKeyOptions) -> Optional[Dict[str, Any]]:
    if options.scopes is None and options.policy is None:
        return None

    restrictions: Dict[str, Any] = {"version": 1}
    if options.scopes is not None:
        restrictions["scopes"] = list(options.scopes)
    if options.policy is not None:
        policy = options.policy
        body: Dict[str, Any] = {"version": policy.version}
        if policy.co_sign_over is not None:
            body["coSignOver"] = policy.co_sign_over
        body["rules"] = {
            asset: {
                key: value
                for key, value in (
                    ("perTxMax", rule.per_tx_max),
                    ("periodCap", rule.period_cap),
                    ("windowMs", rule.window_ms),
                    ("coSignOver", rule.co_sign_over),
                    ("recipients", list(rule.recipients) if rule.recipients else None),
                )
                if value is not None
            }
            for asset, rule in policy.rules.items()
        }
        if policy.recipients is not None:
            body["recipients"] = list(policy.recipients)
        if policy.assets_allowlisted is not None:
            body["assetsAllowlisted"] = policy.assets_allowlisted
        restrictions["policy"] = body
    return restrictions
