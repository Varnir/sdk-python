"""Behaviour no vector pins (marked NOT PINNED in the source): the client's memory
of holds, the owner-key gate, validation, the advisory reserved guard's refusals,
order placement and the order-proposal guards and the pending-approval watcher.
Guardian recovery is in test_recovery_guardian_vectors.py."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

import pytest

from varnir import VarnirClient, VarnirError, VarnirErrorCode
from varnir._keys import _key_hash_hex
from varnir._orders import AwaitingApprovalOrder, OrderLeg, PlacedOrder
from varnir.keys import compute_identity
from varnir.signing import public_key_for_private_key
from varnir.withdrawal_hold import TransferHold

from test_request_vectors import (
    HOLD_L1_DOC,
    HOLD_L2_DOC,
    OTHER,
    OWNER_WIRE,
    PRIVATE_KEY,
    Recorder,
    _json,
)

TRANSPORT_FAKED = True

IDENTITY = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
META = f"/console/stream/{IDENTITY}%3Astream"
STATE = f"/console/stream/{IDENTITY}"
FUTURE = "2099-01-01T00:00:00.000Z"
PAST = "2020-01-01T00:00:00.000Z"
OWNER_META = {"authorities": [{"public": OWNER_WIRE, "type": "secp256k1", "stake": 100, "label": "owner"}]}


def meta_with(stake: int, label: Optional[str] = None) -> Dict[str, Any]:
    return {"authorities": [{"public": OWNER_WIRE, "type": "secp256k1", "stake": stake, **({"label": label} if label else {})}]}


class World:
    """GET routes by path (a doc, or (status, doc)); the ledger answers committed
    with ``ledger`` merged in; anything else is a dead host."""

    def __init__(self, monkeypatch, identity: str = IDENTITY, **client_kwargs: Any) -> None:
        self.routes: Dict[str, Any] = {}
        self.posts: Dict[str, Any] = {}
        self.ledger: Dict[str, Any] = {}
        self.log: List[Any] = []
        self.txs: List[Dict[str, Any]] = []
        monkeypatch.setattr("urllib.request.urlopen", Recorder(self.answer).urlopen)
        monkeypatch.setattr(VarnirClient, "_created_stream_retry_delays", (0, 0, 0, 0, 0))
        self.client = VarnirClient(identity=identity, private_key=PRIVATE_KEY, **client_kwargs)

    def answer(self, verb: str, path: str, body: Optional[str]):
        self.log.append((verb, path))
        if verb == "POST" and body and "$tx" in body:
            self.txs.append(json.loads(body)["$tx"])
            return _json(200, {"$umid": "ab" * 32, "$summary": {"commit": 1}, "$streams": {"new": [], "updated": []}, **self.ledger})
        table = self.posts if verb == "POST" else self.routes
        if path not in table:
            return None
        value = table[path]
        status, doc = value if isinstance(value, tuple) else (200, value)
        return _json(status, doc)

    def gets(self) -> List[str]:
        return [p for v, p in self.log if v == "GET"]


# -- holds --------------------------------------------------------------------------------


def test_a_send_that_reports_a_hold_is_remembered_by_wait_for_transfer(monkeypatch):
    w = World(monkeypatch)
    w.routes["/book/orders"] = []
    w.routes["/console/stream/HOLDL2"] = HOLD_L2_DOC
    w.ledger = {"$responses": [{"id": "HOLDL2", "hold": {"kind": "l2", "state": "held", "until": FUTURE}}]}
    result = w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1")
    assert result.hold is not None and result.hold.id == "HOLDL2" and result.settled
    # Given only the umid string, it still refuses, naming the hold.
    with pytest.raises(VarnirError) as excinfo:
        w.client.wait_for_transfer(result.umid)
    assert excinfo.value.code == VarnirErrorCode.WITHDRAWAL_HELD
    assert (excinfo.value.hold_id, excinfo.value.hold_until) == ("HOLDL2", FUTURE)
    # A SendResult is accepted directly too.
    with pytest.raises(VarnirError):
        w.client.wait_for_transfer(result)


def test_cancelling_a_hold_forgets_it(monkeypatch):
    w = World(monkeypatch)
    w.routes["/console/stream/HOLDL1"] = HOLD_L1_DOC
    hold = TransferHold("HOLDL1", FUTURE, "held", "new-address", None, "l1", 5)
    w.client._remember_hold("u1", hold)
    w.client.cancel_held_transfer("HOLDL1")
    assert w.client._known_holds == {}


def test_cancelling_a_held_invoice_payment_names_the_invoice_wallet(monkeypatch):
    # A held payinvoice records `invoice: {id, wallet, key, tenantId}` on its l2.hold stream; the contract refuses the
    # cancel unless it names that wallet as $o.wallet. A plain ledger hold sends $o.hold alone.
    wallet = "9" * 64
    w = World(monkeypatch)
    w.routes["/console/stream/HOLDL2"] = {
        **HOLD_L2_DOC,
        "invoice": {"id": "b" * 64, "wallet": wallet, "key": "niles:#native:5", "tenantId": None},
    }
    w.client.cancel_held_transfer("HOLDL2")
    assert w.txs[-1]["$o"] == {"hold": {"$stream": "HOLDL2"}, "wallet": {"$stream": wallet}}
    plain = World(monkeypatch)
    plain.routes["/console/stream/HOLDL2"] = HOLD_L2_DOC
    plain.client.cancel_held_transfer("HOLDL2")
    assert plain.txs[-1]["$o"] == {"hold": {"$stream": "HOLDL2"}}


def test_speeding_up_a_held_invoice_payment_is_refused_before_anything_is_sent(monkeypatch):
    w = World(monkeypatch)
    w.routes["/console/stream/HOLDL2"] = {
        **HOLD_L2_DOC,
        "invoice": {"id": "b" * 64, "wallet": "9" * 64, "key": "niles:#native:5", "tenantId": None},
    }
    monkeypatch.setattr(VarnirClient, "_signs_with_owner_key", lambda self, action: True)
    sent = len(w.txs)
    with pytest.raises(VarnirError) as caught:
        w.client.speed_up_transfer("HOLDL2", "ABCDEFGHJKMNPQRS")
    assert caught.value.code == VarnirErrorCode.VALIDATION
    assert len(w.txs) == sent


def test_speeding_up_a_hold_holding_its_tenancy_fee_names_the_shard_and_enters_at_the_tenancy(monkeypatch):
    # Decision D3 + review M2 (chain-client speedUpTransfer): while the hold's `tenantFee` is "held", the release
    # names that shard as $o.tenant and enters at the tenancy family's node (the parent's for a sub-tenancy).
    shard, tenant, parent = "7" * 64, "1" * 64, "8" * 64
    fee = {"tenantId": tenant, "shard": shard, "fee": "105", "asset": "sep:#native"}
    for state, shard_doc, label in [
        ("held", {"kind": "varnir.tenant.shard", "tenantId": tenant}, tenant),
        ("held", {"kind": "varnir.tenant.shard", "tenantId": tenant, "copy": {"parentId": parent}}, parent),
        ("paid", None, None),
    ]:
        w = World(monkeypatch)
        w.routes["/console/stream/HOLDL2"] = {**HOLD_L2_DOC, "tenantFee": {**fee, "state": state}}
        if shard_doc is not None:
            w.routes[f"/console/stream/{shard}"] = shard_doc
        monkeypatch.setattr(VarnirClient, "_signs_with_owner_key", lambda self, action: True)
        labels: List[Optional[str]] = []
        original = VarnirClient._submit

        def spy(self, tx, **kwargs):
            labels.append(kwargs.get("entry_label"))
            return original(self, tx, **kwargs)

        monkeypatch.setattr(VarnirClient, "_submit", spy)
        w.client.speed_up_transfer("HOLDL2", "ABCDEFGHJKMNPQRS")
        want = {"hold": {"$stream": "HOLDL2"}, "recipient": {"$stream": OTHER}}
        if state == "held":
            want["tenant"] = {"$stream": shard}
        assert w.txs[-1]["$o"] == want, state
        assert labels == [label], (state, labels)
        monkeypatch.setattr(VarnirClient, "_submit", original)


def test_a_released_hold_is_forgotten_and_waiting_polls_normally(monkeypatch):
    w = World(monkeypatch)
    hold = TransferHold("HOLDL1", FUTURE, "held", "new-address", None, "l1", 5)
    w.client._remember_hold("u1", hold)
    w.routes["/console/stream/HOLDL1"] = {**HOLD_L1_DOC, "hold": {**HOLD_L1_DOC["hold"], "state": "released-early"}}
    w.routes["/receipt/u1"] = {"success": True, "umid": "u1"}
    assert w.client.wait_for_transfer("u1", interval_seconds=0)["success"] is True
    # A released hold is final, so the client has forgotten it (both maps).
    assert w.client._known_holds == {} and w.client._known_hold_umids == {}


# -- the known-holds memory stays bounded ---------------------------------------------------


def _hold(hold_id: str) -> TransferHold:
    return TransferHold(hold_id, FUTURE, "held", "new-address", None, "l1", 5)


def _hex(n: int) -> str:
    return format(n, "064x")


def test_a_cancelled_known_hold_is_kept_and_still_rejects(monkeypatch):
    w = World(monkeypatch)
    w.client._remember_hold("u1", _hold("HOLDL1"))
    w.routes["/console/stream/HOLDL1"] = {**HOLD_L1_DOC, "hold": {**HOLD_L1_DOC["hold"], "state": "cancelled"}}
    w.routes["/receipt/u1"] = {"success": True, "umid": "u1"}
    for _ in range(2):  # a repeat wait still rejects at once
        with pytest.raises(VarnirError) as excinfo:
            w.client.wait_for_transfer("u1", interval_seconds=0)
        assert excinfo.value.code == VarnirErrorCode.CONTRACT_REJECTED
    assert not any("/receipt/" in g for g in w.gets())
    assert "u1" in w.client._known_holds
    # Released later: the entry and its reverse key both go.
    w.routes["/console/stream/HOLDL1"] = {**HOLD_L1_DOC, "hold": {**HOLD_L1_DOC["hold"], "state": "released"}}
    assert w.client.wait_for_transfer("u1", interval_seconds=0)["success"] is True
    assert "u1" not in w.client._known_holds and "HOLDL1" not in w.client._known_hold_umids


def test_known_holds_older_than_a_hold_are_evicted_on_insert(monkeypatch):
    client = World(monkeypatch).client
    t0 = 1_000_000_000_000
    client._remember_hold(_hex(1), _hold(_hex(101)), t0)
    client._remember_hold(_hex(2), _hold(_hex(102)), t0 + 60_000)
    client._remember_hold(_hex(3), _hold(_hex(103)), t0 + 24 * 3_600_000)  # exactly 24 h after the first
    assert _hex(1) not in client._known_holds and _hex(101) not in client._known_hold_umids
    assert set(client._known_holds) == {_hex(2), _hex(3)}


def test_known_holds_are_capped_oldest_first_and_re_remember_moves_to_newest(monkeypatch):
    client = World(monkeypatch).client
    now = 1_000_000_000_000
    for i in range(1_005):
        client._remember_hold(_hex(i), _hold(_hex(10_000 + i)), now + i)
    assert len(client._known_holds) == 1_000 and len(client._known_hold_umids) == 1_000
    assert all(_hex(i) not in client._known_holds for i in range(5))
    assert _hex(5) in client._known_holds and _hex(1_004) in client._known_holds
    # Re-remembering an existing umid refreshes it to newest rather than duplicating.
    client._remember_hold(_hex(5), _hold(_hex(10_005)), now + 2_000)
    client._remember_hold(_hex(2_000), _hold(_hex(12_000)), now + 2_001)
    assert _hex(5) in client._known_holds and _hex(6) not in client._known_holds
    assert len(client._known_holds) == 1_000


class _NoScanDict(dict):
    def __iter__(self):
        raise AssertionError("forget_hold scanned the map")

    def items(self):
        raise AssertionError("forget_hold scanned the map")

    def values(self):
        raise AssertionError("forget_hold scanned the map")


def test_forget_hold_is_a_direct_lookup(monkeypatch):
    client = World(monkeypatch).client
    now = 1_000_000_000_000
    for i in range(1_000):
        client._remember_hold(_hex(i), _hold(_hex(10_000 + i)), now)
    client._known_holds = _NoScanDict(client._known_holds)
    client._forget_hold(_hex(10_500))
    assert _hex(500) not in client._known_holds and _hex(10_500) not in client._known_hold_umids
    assert len(client._known_holds) == 999
    client._forget_hold("0" * 63 + "z")  # an unknown hold is a no-op
    assert len(client._known_holds) == 999


def test_an_owner_key_that_hashes_to_the_identity_needs_no_authority_read(monkeypatch):
    owner_identity = compute_identity(public_key_for_private_key(PRIVATE_KEY))
    w = World(monkeypatch, identity=owner_identity)
    w.routes[f"/console/stream/{owner_identity}"] = {"restrictions": {}}
    w.client.set_withdrawal_hold(False)
    assert w.gets() == [f"/console/stream/{owner_identity}"]  # only the read-back, no :stream meta read
    assert len(w.txs) == 1


def test_a_key_that_is_not_the_owner_cannot_turn_protection_off(monkeypatch):
    w = World(monkeypatch)
    w.routes[META] = meta_with(80, "treasury")
    w.routes[STATE] = {"restrictions": {}}
    with pytest.raises(VarnirError) as excinfo:
        w.client.set_withdrawal_hold(False)
    assert excinfo.value.code == VarnirErrorCode.HOLD_OWNER_KEY_REQUIRED
    assert w.txs == []


@pytest.mark.parametrize(
    ("ids", "options"),
    [
        ([], {}),
        (["zz" * 32], {}),
        (["ab" * 31], {}),
        ("ab" * 32, {}),
        (["ab" * 32], {"ledger_transfer_umids": "ab" * 32}),
    ],
)
def test_learn_known_addresses_validates_before_sending(monkeypatch, ids, options):
    w = World(monkeypatch)
    with pytest.raises(VarnirError) as excinfo:
        w.client.learn_known_addresses(ids, **options)
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert w.log == [] and w.txs == []


def test_learn_known_addresses_lowercases_and_dedupes_in_order(monkeypatch):
    w = World(monkeypatch)
    w.routes[STATE] = {"withdrawHold": {"known": {}}}
    w.ledger = {"$responses": [{"added": 2}]}
    result = w.client.learn_known_addresses(["BB" * 32, "aa" * 32, "bb" * 32])
    assert result.added == 2
    assert w.txs[0]["$r"] == {"sign0": "bb" * 32, "sign1": "aa" * 32}


def test_turning_protection_on_needs_no_read_and_reports_the_submit_time(monkeypatch):
    w = World(monkeypatch)
    change = w.client.set_withdrawal_hold(True)
    assert w.gets() == []
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", change.effective_at)


def test_turning_it_off_with_no_answer_at_all_estimates_24_hours(monkeypatch):
    import time

    w = World(monkeypatch)
    w.routes[META] = OWNER_META
    w.routes[STATE] = {"restrictions": {}}  # no withdrawHold block to read back
    before = time.time()
    change = w.client.set_withdrawal_hold(False)
    from varnir.withdrawal_hold import parse_instant_ms

    assert abs(parse_instant_ms(change.effective_at) / 1000 - (before + 86_400)) < 5


def test_set_withdrawal_hold_refuses_a_non_boolean(monkeypatch):
    w = World(monkeypatch)
    with pytest.raises(VarnirError) as excinfo:
        w.client.set_withdrawal_hold("yes")  # type: ignore[arg-type]
    assert excinfo.value.code == VarnirErrorCode.VALIDATION


def test_wait_for_transfer_times_out_without_claiming_failure(monkeypatch):
    w = World(monkeypatch)
    with pytest.raises(VarnirError) as excinfo:
        w.client.wait_for_transfer("nothing", timeout_seconds=0)
    assert excinfo.value.code == VarnirErrorCode.NOT_FOUND
    assert "not evidence the transaction failed" in excinfo.value.message


# -- the advisory reserved guard ------------------------------------------------------------


def _own_order(give: str) -> Dict[str, Any]:
    return {
        "orderHash": "H1",
        "order": {"maker": IDENTITY, "give": {"network": "TRX-NILE", "token": "#native", "amount": give}},
    }


def test_a_debit_that_would_strand_an_open_order_is_refused(monkeypatch):
    w = World(monkeypatch)
    w.routes["/book/orders"] = [_own_order("1000000")]
    w.routes[STATE] = {"layer2": {"TRX-NILE": {"#native": {"balance": "1500000"}}}}
    with pytest.raises(VarnirError) as excinfo:
        w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1")  # 1000000 > 500000 available
    assert excinfo.value.code == VarnirErrorCode.INSUFFICIENT_BALANCE
    assert "available balance of 500000" in excinfo.value.message
    assert w.txs == []
    w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="0.4")  # 400000 fits
    assert len(w.txs) == 1


def test_an_approved_orders_hold_is_not_reserved_twice(monkeypatch):
    w = World(monkeypatch)
    w.routes["/book/orders"] = [_own_order("1000000")]
    w.routes[STATE] = {
        "layer2": {"TRX-NILE": {"#native": {"balance": "1500000"}}},
        "orderHold": {"H1": {"network": "TRX-NILE", "token": "#native", "amount": "1000000"}},
    }
    w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1.5")
    assert len(w.txs) == 1


def test_with_nothing_reserved_the_balance_is_not_read(monkeypatch):
    w = World(monkeypatch)
    w.routes["/book/orders"] = []
    w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1")
    assert STATE not in w.gets()


def test_an_unreadable_book_lets_the_operation_proceed(monkeypatch):
    w = World(monkeypatch)
    w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1")
    assert len(w.txs) == 1


def test_strict_reserved_guard_refuses_when_the_book_is_unreadable(monkeypatch):
    w = World(monkeypatch, strict_reserved_guard=True)
    with pytest.raises(VarnirError) as excinfo:
        w.client.transfer_on_ledger(to_identity=OTHER, chain="niles", amount="1")
    assert excinfo.value.code == VarnirErrorCode.NODE_UNREACHABLE
    assert w.txs == []


def test_the_book_falls_back_to_the_legacy_route_when_not_a_list(monkeypatch):
    w = World(monkeypatch)
    w.routes["/book/orders"] = {"error": "LEVEL_NOT_FOUND"}
    w.routes["/orders"] = [_own_order("5")]
    assert [e.order_hash for e in w.client.get_order_book()] == ["H1"]
    assert w.gets() == ["/book/orders", "/orders"]


# -- order placement and proposals ------------------------------------------------------------


LEG = OrderLeg(chain="niles", amount="1.5")
PROPOSAL = "PROPORDER"


def _proposal_doc(**over: Any) -> Dict[str, Any]:
    doc = {
        "kind": "swap-order",
        "identity": IDENTITY,
        "order": {
            "maker": IDENTITY,
            "give": {"network": "TRX-NILE", "token": "#native", "amount": "1500000"},
            "want": {"network": "TRX-NILE", "token": "#native", "amount": "1500000"},
            "expire": 4_070_908_800_000,
            "salt": "aa",
        },
        "sig": "SIG",
        "orderHash": "ORDERHASH",
        "proposedBy": "f" * 64,
        "at": PAST,
        "expiresAt": FUTURE,
    }
    doc.update(over)
    return doc


def test_place_order_posts_when_this_key_can_trade_alone(monkeypatch):
    w = World(monkeypatch)
    w.routes[META] = OWNER_META
    w.routes[STATE] = {}
    for gateway_path in ("/order",):
        w.posts[gateway_path] = {"status": "ok"}
    placed = w.client.place_order(give=LEG, want=LEG, expire_ms=4_070_908_800_000)
    assert isinstance(placed, PlacedOrder) and placed.status == "posted"
    assert w.txs == []


def test_place_order_raises_a_proposal_when_a_second_key_must_approve(monkeypatch):
    w = World(monkeypatch)
    w.routes[META] = meta_with(80, "treasury")
    w.routes[STATE] = {"hasTreasury": True}
    w.ledger = {"$responses": [{"proposal": PROPOSAL, "expiresAt": FUTURE}]}
    placed = w.client.place_order(give=LEG, want=LEG, expire_ms=4_070_908_800_000)
    assert isinstance(placed, AwaitingApprovalOrder)
    assert (placed.status, placed.proposal, placed.expires_at) == ("awaiting_approval", PROPOSAL, FUTURE)
    assert w.txs[0]["$entry"] == "proposeOrder"
    assert "/order" not in [p for v, p in w.log if v == "POST"]


def test_place_order_raises_that_order_for_approval_once_when_the_gateways_demand_it(monkeypatch):
    w = World(monkeypatch)
    w.routes[META] = OWNER_META
    w.routes[STATE] = {}
    w.posts["/order"] = {"status": "fail", "code": "APPROVAL_REQUIRED", "error": "needs approval"}
    w.ledger = {"$responses": [{"proposal": PROPOSAL}]}
    placed = w.client.place_order(give=LEG, want=LEG, expire_ms=4_070_908_800_000)
    assert isinstance(placed, AwaitingApprovalOrder) and placed.proposal == PROPOSAL
    assert len(w.txs) == 1


def test_a_proposal_the_ledger_does_not_name_is_outcome_unknown(monkeypatch):
    w = World(monkeypatch)
    with pytest.raises(VarnirError) as excinfo:
        w.client.propose_order(give=LEG, want=LEG, expire_ms=4_070_908_800_000)
    assert excinfo.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert excinfo.value.committed_umid == "ab" * 32


def _approve_world(monkeypatch, doc: Dict[str, Any], meta: Dict[str, Any]) -> World:
    w = World(monkeypatch)
    w.routes[f"/console/stream/{PROPOSAL}"] = doc
    w.routes[META] = meta
    w.routes[STATE] = {"restrictions": {}}
    return w


@pytest.mark.parametrize(
    ("doc", "meta", "code"),
    [
        (_proposal_doc(approved="u", approvedBy="k"), meta_with(80, "treasury"), VarnirErrorCode.ALREADY_SETTLED),
        (_proposal_doc(voided="u", voidedBy="k"), meta_with(80, "treasury"), VarnirErrorCode.ALREADY_SETTLED),
        (_proposal_doc(expiresAt=PAST), meta_with(80, "treasury"), VarnirErrorCode.EXPIRED),
        (_proposal_doc(), meta_with(50), VarnirErrorCode.NOT_OWNER),
        (_proposal_doc(), meta_with(80, "read"), VarnirErrorCode.NOT_OWNER),
        (_proposal_doc(proposedBy=_key_hash_hex(OWNER_WIRE)), meta_with(80, "treasury"), VarnirErrorCode.TREASURY_GATED),
    ],
)
def test_approve_order_refuses_before_signing(monkeypatch, doc, meta, code):
    w = _approve_world(monkeypatch, doc, meta)
    with pytest.raises(VarnirError) as excinfo:
        w.client.approve_order(PROPOSAL)
    assert excinfo.value.code == code
    assert w.txs == []


def test_approve_order_names_the_proposal_and_sends_no_terms(monkeypatch):
    w = _approve_world(monkeypatch, _proposal_doc(), meta_with(80, "treasury"))
    out = w.client.approve_order(PROPOSAL)
    assert out == {"proposal": PROPOSAL, "orderHash": "ORDERHASH", "umid": "ab" * 32}
    assert w.txs[0]["$o"] == {"proposal": {"$stream": PROPOSAL}} and w.txs[0]["$i"] == {"maker": {"$stream": IDENTITY}}


def test_approve_order_of_a_stream_that_is_not_a_proposal_is_not_found(monkeypatch):
    w = World(monkeypatch)
    w.routes[f"/console/stream/{PROPOSAL}"] = {"layer2": {}}
    with pytest.raises(VarnirError) as excinfo:
        w.client.approve_order(PROPOSAL)
    assert excinfo.value.code == VarnirErrorCode.NOT_FOUND


@pytest.mark.parametrize(
    ("doc", "meta", "code"),
    [
        (_proposal_doc(approved="u"), meta_with(80, "treasury"), VarnirErrorCode.ALREADY_SETTLED),
        (_proposal_doc(voided="u"), meta_with(80, "treasury"), VarnirErrorCode.ALREADY_SETTLED),
        (_proposal_doc(), meta_with(50), VarnirErrorCode.NOT_OWNER),
        (_proposal_doc(proposedBy=_key_hash_hex(OWNER_WIRE)), meta_with(0, "offledger"), VarnirErrorCode.NOT_OWNER),
    ],
)
def test_void_order_proposal_refuses_before_signing(monkeypatch, doc, meta, code):
    w = _approve_world(monkeypatch, doc, meta)
    with pytest.raises(VarnirError) as excinfo:
        w.client.void_order_proposal(PROPOSAL)
    assert excinfo.value.code == code
    assert w.txs == []


def test_the_proposer_may_void_its_own_proposal_even_at_low_stake(monkeypatch):
    w = _approve_world(monkeypatch, _proposal_doc(proposedBy=_key_hash_hex(OWNER_WIRE)), meta_with(50))
    assert w.client.void_order_proposal(PROPOSAL) == {"proposal": PROPOSAL, "umid": "ab" * 32}
    assert w.txs[0]["$entry"] == "voidOrder"


def test_release_order_hold_defaults_to_this_identity(monkeypatch):
    w = World(monkeypatch)
    w.client.release_order_hold("H1")
    w.client.release_order_hold("H2", OTHER)
    assert [t["$o"]["owner"] for t in w.txs] == [
        {"$stream": IDENTITY, "orderHash": "H1"},
        {"$stream": OTHER, "orderHash": "H2"},
    ]


def test_pending_order_approvals_skip_what_is_already_approved_or_voided(monkeypatch):
    w = World(monkeypatch)
    w.routes[STATE] = {"pendingOrderApprovals": {"P1": {}, "P2": {}, "P3": {"give": {"network": "X", "token": "#native", "amount": "1"}}}}
    w.routes["/console/stream/P1"] = _proposal_doc()
    w.routes["/console/stream/P2"] = _proposal_doc(approved="u")
    w.routes["/console/stream/P3"] = _proposal_doc()
    got = w.client.list_pending_order_approvals()
    assert [p.id for p in got] == ["P1", "P3"]
    assert got[1].give == {"network": "X", "token": "#native", "amount": "1"}  # the summary's, else the proposal's
    assert got[0].expire == 4_070_908_800_000 and got[0].is_expired is False


# -- leave_tenant ----------------------------------------------------------------------------------


def test_leave_tenant_validates_before_signing(monkeypatch):
    w = World(monkeypatch)
    with pytest.raises(VarnirError):
        w.client.leave_tenant(tenant_id=IDENTITY)  # this identity, not a tenant master
    assert w.txs == []


# -- watch_pending_approvals -------------------------------------------------------------------------


def test_the_watcher_polls_at_once_reports_each_id_once_and_survives_errors(monkeypatch):
    from varnir._keys import PendingApproval

    def approval(i: str) -> PendingApproval:
        return PendingApproval(i, "u", None, None, None, None, None, None, False)

    polls = iter([[approval("a")], [approval("a"), approval("b")], RuntimeError("bad minute"), [approval("b"), approval("c")], []])
    client = VarnirClient(identity=IDENTITY, private_key=PRIVATE_KEY)

    def fake_list():
        item = next(polls)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(client, "list_pending_approvals", fake_list)
    sleeps: List[float] = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    seen: List[str] = []
    errors: List[BaseException] = []
    state = {"polls": 0}

    def should_continue() -> bool:
        return state["polls"] < 5

    def on_pending(a: PendingApproval) -> None:
        seen.append(a.id)
        if a.id == "b":
            state["polls"] += 0  # reporting does not advance the poll count

    original = client.list_pending_approvals

    def counted():
        state["polls"] += 1
        return original()

    monkeypatch.setattr(client, "list_pending_approvals", counted)
    client.watch_pending_approvals(on_pending, interval_seconds=7, should_continue=should_continue, on_error=errors.append)
    assert seen == ["a", "b", "c"]
    assert [str(e) for e in errors] == ["bad minute"]
    assert sleeps == [7, 7, 7, 7]  # each wait comes AFTER a poll finished; none after the last


def test_an_error_in_the_callback_goes_to_on_error_and_does_not_end_the_watch(monkeypatch):
    from varnir._keys import PendingApproval

    client = VarnirClient(identity=IDENTITY, private_key=PRIVATE_KEY)
    monkeypatch.setattr(client, "list_pending_approvals", lambda: [PendingApproval("a", "u", None, None, None, None, None, None, False)])
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = {"n": 0}
    errors: List[BaseException] = []

    def on_pending(_a):
        raise ValueError("handler broke")

    def should_continue():
        calls["n"] += 1
        return calls["n"] <= 4

    client.watch_pending_approvals(on_pending, interval_seconds=0, should_continue=should_continue, on_error=errors.append)
    assert len(errors) == 1  # reported once: the id is seen, so it is not retried
