"""``transfer_on_ledger(tenant={"id": ...})`` end to end, with the network stubbed
at the single-request seam (``varnir.transport._request``), plus the entry-node
and lock-retry rules it relies on.

The vectors (``test_tenant_tag_vectors.py``) pin the bytes; these pin the
behaviour around them: nothing is signed or sent unless the nodes agree, the
transfer is signed by the sender alone and enters at the tenant family's node,
and no gateway is contacted unless the caller opted in.
"""

from __future__ import annotations

import json
import urllib.error
from typing import Any, Dict, List, Optional

import pytest

from varnir import VarnirErrorCode
from varnir.client import VarnirClient
from varnir.entry_node import (
    entry_node_order,
    is_lock_refusal,
    send_to_stream_node,
    tenant_entry_label,
)
from varnir.errors import VarnirError
from varnir.tenant_tag import tenant_member_hash
from varnir.transport import LedgerRejection

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
TENANT = "a" * 64
PARENT = "b" * 64
RECIPIENT = "c" * 64
NODES = [f"https://node{n}-testnet.varnir.site" for n in (1, 2, 3, 4)]
NOW_MS = 1_800_000_000_000


def _master(tenant_id: str = TENANT, **extra: Any) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "_id": tenant_id,
        "_rev": "5-0",
        "kind": "varnir.tenant",
        "tenantId": tenant_id,
        "suspended": False,
        "signing": {"mode": "membership", "leaseMs": 2_592_000_000},
        "feeConfig": {"version": 2, "shards": 4, "rates": {"transfer": {"bps": 100, "flat": "5"}}},
    }
    doc.update(extra)
    return doc


def _member(master: Dict[str, Any]) -> Dict[str, Any]:
    future = 4_000_000_000_000  # year 2096: valid whenever this runs
    return {
        "_id": ID,
        "_rev": "9-0",
        "tm": {"h": tenant_member_hash(master, ID), "issued": 1, "expires": future},
    }


class Network:
    """Four nodes holding the same streams unless a test says otherwise."""

    def __init__(self, monkeypatch, streams: Dict[str, Dict[str, Any]]):
        self.streams = streams
        self.down: set = set()
        self.reads: List[tuple] = []
        self.posts: List[tuple] = []
        self.ledger_replies: List[Any] = []
        self.gateway_calls: List[str] = []
        monkeypatch.setattr("varnir.transport._request", self._request)
        monkeypatch.setattr("varnir.client.gateway_get", self._gateway_get)

    def _gateway_get(self, _gateways, path, **_kw):
        self.gateway_calls.append(path)
        return {"notFound": True}

    def _request(self, url: str, *, body, timeout):
        node = NODES.index(url.split("/", 3)[0] + "//" + url.split("/")[2])
        if node in self.down:
            raise urllib.error.URLError("connection refused")
        payload = json.loads(body)
        if url.endswith("/a/stream"):
            self.reads.append((node, payload))
            out = []
            for sid in payload["$streams"]:
                bare = sid.split(":")[0]
                if bare in self.streams:
                    if sid.endswith(":stream"):
                        out.append({"_id": sid, "_rev": "1-0", "umid": "u" * 64})
                    else:
                        out.append(self.streams[bare])
            return json.dumps(out)
        self.posts.append((node, body.decode(), payload))
        reply = self.ledger_replies.pop(0) if self.ledger_replies else {}
        if callable(reply):
            reply = reply()
        if isinstance(reply, Exception):
            raise reply
        return json.dumps(
            reply or {"$umid": "umid-1", "$summary": {"total": 4, "vote": 4, "commit": 1}}
        )


def _client(**kw: Any) -> VarnirClient:
    # These tests were written for strict 2-of-4 reads; the default is now one node.
    kw.setdefault("node_read_quorum", 2)
    return VarnirClient(identity=ID, private_key=KEY, **kw)


def _send(client: VarnirClient, **kw: Any):
    # 0.00000000000001 of an 18-decimals native coin = 10000 raw.
    args = dict(chain="sep", amount="0.00000000000001", to_identity=RECIPIENT, tenant={"id": TENANT})
    args.update(kw)
    return client.transfer_on_ledger(**args)


@pytest.fixture
def net(monkeypatch):
    master = _master()
    return Network(monkeypatch, {TENANT: master, ID: _member(master)})


def test_a_tagged_transfer_is_built_signed_by_the_sender_alone_and_sent_by_the_sdk(net):
    result = _send(_client(), fixed_expire_at=NOW_MS)

    assert result.umid == "umid-1"
    assert result.tenant is not None
    assert result.tenant.quote == {"fee": "105", "total": "10105"}
    assert len(result.tenant.shard_id) == 64

    assert len(net.posts) == 1
    node, raw, payload = net.posts[0]
    assert list(payload["$sigs"]) == [ID]  # the sender, never a tenant signature
    tx = payload["$tx"]
    assert tx["$i"]["owner"]["tenant"] == {"id": TENANT, "version": 2, "maxFee": "105"}
    assert tx["$o"]["tenant"] == {"$stream": result.tenant.shard_id}
    assert tx["$expire"] == NOW_MS
    # The signed bytes keep the reference's key order.
    assert list(tx) == ["$contract", "$namespace", "$entry", "$i", "$o", "$r", "$expire"]
    assert raw.index('"$tx"') < raw.index('"$sigs"')
    # No tenant gateway, and no gateway at all, on the happy path.
    assert net.gateway_calls == []


def test_it_enters_at_the_tenant_familys_node(net):
    _send(_client())
    expected = NODES.index(entry_node_order(NODES, tenant_entry_label(TENANT))[0])
    assert net.posts[0][0] == expected


def test_the_member_and_the_master_are_read_in_one_request_per_node(net):
    _send(_client())
    assert len(net.reads) == 4
    for _node, payload in net.reads:
        assert payload == {"$streams": [TENANT, f"{TENANT}:stream", ID, f"{ID}:stream"]}


def test_one_answering_node_is_never_trusted_and_nothing_is_signed(net):
    net.down = {1, 2, 3}
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED
    assert "Could not read the tenant master" in excinfo.value.message
    assert net.posts == []
    assert net.gateway_calls == []  # the fallback is opt-in


def test_a_failed_own_stream_read_is_a_read_failure_not_not_a_member(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master})  # this identity's stream is held by no node
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED
    assert "own stream" in excinfo.value.message
    assert net.posts == []


def test_a_stream_with_no_membership_record_is_not_a_member(monkeypatch):
    net = Network(monkeypatch, {TENANT: _master(), ID: {"_id": ID, "_rev": "9-0"}})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.TENANT_NOT_MEMBER
    assert net.posts == []


def test_a_membership_past_expires_is_still_a_member_no_lease(monkeypatch):
    # No membership lease (2026-11-30): ``tm.expires`` is not read, as the ledger reads it not.
    master = _master()
    member = _member(master)
    member["tm"]["expires"] = 5
    net = Network(monkeypatch, {TENANT: master, ID: member})
    _send(_client())
    assert len(net.posts) == 1


def test_a_live_tenant_needs_its_gateway(monkeypatch):
    master = _master(signing={"mode": "live"})
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.TENANT_NEEDS_GATEWAY
    assert net.posts == []


def test_a_suspended_tenant_is_contract_rejected(monkeypatch):
    master = _master(suspended=True)
    Network(monkeypatch, {TENANT: master, ID: _member(master)})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.CONTRACT_REJECTED


def test_a_non_tenant_stream_is_not_found(monkeypatch):
    Network(monkeypatch, {TENANT: {"_id": TENANT, "_rev": "1-0", "kind": "something.else"}, ID: {"_id": ID, "_rev": "1-0"}})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.NOT_FOUND


def test_a_sub_tenant_reads_its_parent_and_enters_at_the_parents_node(monkeypatch):
    parent = _master(PARENT, feeConfig={"version": 7, "shards": 2, "rates": {"transfer": {"bps": 50, "flat": "0"}}})
    sub = _master(TENANT, parentId=PARENT, feeConfig={"version": 3, "shards": 2, "rates": {"transfer": {"bps": 10, "flat": "0"}}, "terms": {"baseAdjustBps": 0}})
    net = Network(monkeypatch, {TENANT: sub, PARENT: parent, ID: _member(sub)})

    result = _send(_client())

    assert [p["$streams"] for _n, p in net.reads if len(p["$streams"]) == 2] == [[PARENT, f"{PARENT}:stream"]] * 4
    tx = net.posts[0][2]["$tx"]
    assert tx["$i"]["owner"]["tenant"]["parentVersion"] == 7
    assert tx["$r"]["parent"] == PARENT
    assert result.tenant.quote["base"] == "50" and result.tenant.quote["overlay"] == "10"
    assert net.posts[0][0] == NODES.index(entry_node_order(NODES, PARENT)[0])


def test_a_sub_tenants_unreadable_parent_is_a_read_failure(monkeypatch):
    sub = _master(TENANT, parentId=PARENT)
    net = Network(monkeypatch, {TENANT: sub, ID: _member(sub)})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED
    assert "parent master" in excinfo.value.message
    assert net.posts == []


def test_the_gateway_fallback_is_asked_only_when_opted_in(monkeypatch):
    net = Network(monkeypatch, {})
    net.down = {0, 1, 2, 3}
    with pytest.raises(VarnirError) as excinfo:
        _send(_client(node_read_gateway_fallback=True))
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED
    # Both ids failed their node read, so both are asked through the gateways.
    assert net.gateway_calls == [f"/console/stream/{TENANT}", f"/console/stream/{ID}"]
    assert "the gateway fallback found nothing either" in excinfo.value.message


def test_a_higher_quorum_is_honoured(net):
    net.down = {3}
    _send(_client(node_read_quorum=3))  # three nodes still agree
    net.down = {2, 3}
    with pytest.raises(VarnirError) as excinfo:
        _send(_client(node_read_quorum=3))
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED


@pytest.mark.parametrize("bad", [0, -1, True, 2.0, "2"])
def test_a_quorum_below_one_is_refused_when_the_client_is_built(bad):
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=ID, private_key=KEY, node_read_quorum=bad)
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "at least 1" in excinfo.value.message


def test_the_default_reads_one_node(net):
    _send(VarnirClient(identity=ID, private_key=KEY))
    # Node 1 answered both ids, so no other node was asked.
    assert {n for n, _p in net.reads} == {0}


def test_the_defaults_are_one_node_and_no_gateway_fallback():
    c = VarnirClient(identity=ID, private_key=KEY)
    assert c.node_read_quorum == 1
    assert c.node_read_gateway_fallback is False


@pytest.mark.parametrize("tenant", [{}, {"id": "nope"}, {"id": "A" * 64}, {"id": 5}, "x"])
def test_a_bad_tenant_id_is_a_validation_error_before_any_read(net, tenant):
    with pytest.raises(VarnirError) as excinfo:
        _send(_client(), tenant=tenant)
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert net.reads == [] and net.posts == []


def test_a_read_client_is_told_it_needs_a_key_before_any_read(net):
    with pytest.raises(VarnirError) as excinfo:
        _send(VarnirClient(identity=ID))
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert net.reads == []


def test_a_ledger_rejection_is_raised_not_swallowed(net):
    net.ledger_replies = [{"$summary": {"total": 4, "vote": 0, "commit": 0, "errors": ["Part-Balance to low : 0"]}}]
    with pytest.raises(LedgerRejection) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.INSUFFICIENT_BALANCE


def test_an_untagged_transfer_is_unchanged_and_reads_no_node(monkeypatch):
    sent = []
    monkeypatch.setattr(
        "varnir.client.send_to_any_node",
        lambda nodes, body, **kw: sent.append(json.loads(body)) or {"$umid": "u"},
    )
    result = VarnirClient(identity=ID, private_key=KEY).transfer_on_ledger(
        chain="sep", amount="0.00000000000001", to_identity=RECIPIENT
    )
    assert result.tenant is None
    assert "tenant" not in sent[0]["$tx"]["$i"]["owner"]


# --- entry node ---------------------------------------------------------

# Shared with the TypeScript SDK's test/entry-node.test.ts and
# the tenant gateway's test/entry-node.test.ts: the order of node positions for
# the label `<c> * 64`.
ENTRY_VECTORS = {"a": [2, 0, 1, 3], "b": [3, 1, 2, 0], "c": [0, 1, 3, 2], "d": [1, 3, 2, 0], "e": [0, 3, 1, 2]}


@pytest.mark.parametrize("letter", sorted(ENTRY_VECTORS))
def test_entry_node_order_matches_the_gateways(letter):
    order = entry_node_order(NODES, tenant_entry_label(letter * 64))
    assert [NODES.index(n) for n in order] == ENTRY_VECTORS[letter]


def test_the_tenant_label_is_lower_case():
    assert tenant_entry_label("A" * 64) == "a" * 64


def test_ties_keep_position_order():
    assert entry_node_order(["x"], "any") == ["x"]
    assert sorted(entry_node_order(NODES, "any")) == sorted(NODES)


# --- lock-refusal retry -------------------------------------------------


def _locks(then_commit_after: int):
    calls: List[List[str]] = []

    def fake(nodes, body, **_kw):
        calls.append(list(nodes))
        if len(calls) <= then_commit_after:
            raise LedgerRejection("Busy Locks : stream is locked")
        return {"$umid": "ok"}

    return fake, calls


def test_a_lock_refusal_is_retried_with_the_identical_bytes(monkeypatch):
    fake, calls = _locks(2)
    slept: List[float] = []
    bodies: List[str] = []
    monkeypatch.setattr(
        "varnir.entry_node.send_to_any_node",
        lambda nodes, body, **kw: bodies.append(body) or fake(nodes, body, **kw),
    )
    out = send_to_stream_node(
        NODES, "BYTES", label=TENANT, sleep=slept.append, rand=lambda: 1.0
    )
    assert out == {"$umid": "ok"}
    assert bodies == ["BYTES"] * 3
    assert slept == [0.25, 0.5]  # doubling, jitter at its top
    assert all(c == entry_node_order(NODES, TENANT) for c in calls)


def test_lock_retries_stop_after_four_sends_and_raise_the_refusal(monkeypatch):
    fake, calls = _locks(99)
    monkeypatch.setattr("varnir.entry_node.send_to_any_node", fake)
    with pytest.raises(LedgerRejection) as excinfo:
        send_to_stream_node(NODES, "B", label=TENANT, sleep=lambda s: None)
    assert len(calls) == 4
    assert is_lock_refusal(excinfo.value.message)


def test_any_other_rejection_is_not_retried(monkeypatch):
    calls = []

    def fake(nodes, body, **_kw):
        calls.append(1)
        raise LedgerRejection("Part-Balance to low : 0")

    monkeypatch.setattr("varnir.entry_node.send_to_any_node", fake)
    with pytest.raises(LedgerRejection):
        send_to_stream_node(NODES, "B", label=TENANT, sleep=lambda s: None)
    assert len(calls) == 1


def test_a_lock_refusal_after_a_transport_failure_is_never_retried(monkeypatch):
    calls = []

    def fake(nodes, body, **_kw):
        calls.append(1)
        raise LedgerRejection("Busy Locks", after_transport_failure=True)

    monkeypatch.setattr("varnir.entry_node.send_to_any_node", fake)
    with pytest.raises(LedgerRejection):
        send_to_stream_node(NODES, "B", label=TENANT, sleep=lambda s: None)
    assert len(calls) == 1


def test_transaction_exists_on_a_resend_is_an_unknown_outcome(monkeypatch):
    seq = iter([LedgerRejection("IBL01 locked"), LedgerRejection("Transaction Exists")])

    def fake(nodes, body, **_kw):
        raise next(seq)

    monkeypatch.setattr("varnir.entry_node.send_to_any_node", fake)
    with pytest.raises(LedgerRejection) as excinfo:
        send_to_stream_node(NODES, "B", label=TENANT, sleep=lambda s: None)
    assert excinfo.value.after_transport_failure is True


# --- the wire -----------------------------------------------------------


def test_node_reads_send_a_normal_user_agent_not_urllibs_default(monkeypatch):
    """Cloudflare refuses Python-urllib's default agent with 403 / error 1010."""
    from varnir import transport

    captured = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        data = [b"[]", b""]

        def read(self, n=-1):
            return data.pop(0)

    def fake_open(self, req, data=None, timeout=None):
        captured["req"] = req
        return _Resp()

    # Node reads go through a tracked opener (so the deadline can close the socket).
    monkeypatch.setattr(transport.urllib.request.OpenerDirector, "open", fake_open)
    from varnir.node_read import read_streams_from_nodes

    read_streams_from_nodes(["https://n.test"], [TENANT])
    req = captured["req"]
    assert req.get_method() == "POST"
    assert req.full_url == "https://n.test/a/stream"
    assert not req.get_header("User-agent").startswith("Python-urllib")
    assert req.get_header("Content-type") == "application/json"
    assert req.get_header("Accept") == "application/json"


def test_volatile_and_suffixed_ids_are_refused_before_sending(monkeypatch):
    from varnir.node_read import read_streams_from_nodes

    monkeypatch.setattr("varnir.transport._request", lambda *a, **k: pytest.fail("sent"))
    for bad in (f"{TENANT}:volatile", f"{TENANT}:stream", ""):
        with pytest.raises(VarnirError) as excinfo:
            read_streams_from_nodes(NODES, [bad])
        assert excinfo.value.code is VarnirErrorCode.VALIDATION


# ---- Tag-free tenancy fees (plan B7, review M3/M4 in the backlog): with no ``tenant``, a member's transfer is
# tagged for the tenancy its own record names (``tm.m``); anyone else sends untagged as before. ----


def _member_m(master: Dict[str, Any], **tm: Any) -> Dict[str, Any]:
    doc = _member(master)
    doc["tm"]["m"] = master["tenantId"]
    doc["tm"].update(tm)
    return doc


def _auto(client: VarnirClient, **kw: Any):
    args = dict(chain="sep", amount="0.00000000000001", to_identity=RECIPIENT)
    args.update(kw)
    return client.transfer_on_ledger(**args)


def _reject(message: str) -> Dict[str, Any]:
    return {"$umid": "umid-x", "$summary": {"total": 4, "vote": 0, "commit": 0, "errors": [message]}}


def test_no_tenant_a_member_names_its_shard_and_a_bound(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    result = _auto(_client())
    tx = net.posts[0][2]["$tx"]
    # No cap: the tag-free form, no id and no bound filled in (the ledger refuses a fee above 3% of the amount).
    assert tx["$i"]["owner"]["tenant"] == {"version": 2}
    assert tx["$o"]["tenant"] == {"$stream": result.tenant.shard_id}
    assert "$r" not in tx
    assert result.tenant.quote == {"fee": "105", "total": "10105"}
    expected = NODES.index(entry_node_order(NODES, tenant_entry_label(TENANT))[0])
    assert net.posts[0][0] == expected


@pytest.mark.parametrize(
    "name",
    ["no-record", "no-m", "revoked", "stopped", "live", "no-master"],
)
def test_no_tenant_sends_untagged_as_before(monkeypatch, name):
    master = _master()
    streams: Dict[str, Any] = {TENANT: master, ID: _member_m(master)}
    if name == "no-record":
        streams[ID] = {"_id": ID, "_rev": "9-0"}
    elif name == "no-m":
        streams[ID] = _member(master)
    elif name == "revoked":
        streams[TENANT] = _master(revokedBefore=5)
    elif name == "stopped":
        streams[TENANT] = _master(suspended=True)
    elif name == "live":
        streams[TENANT] = _master(signing={"mode": "live"})
    elif name == "no-master":
        del streams[TENANT]
    net = Network(monkeypatch, streams)
    result = _auto(_client())
    tx = net.posts[0][2]["$tx"]
    assert "tenant" not in tx["$i"]["owner"]
    assert "tenant" not in tx.get("$o", {})
    assert result.tenant is None


def test_no_tenant_a_fee_above_the_one_shown_is_refused_before_signing(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    with pytest.raises(VarnirError) as excinfo:
        _auto(_client(), max_tenant_fee="104")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert net.posts == []
    _auto(_client(), max_tenant_fee="105")
    assert len(net.posts) == 1
    tx = net.posts[0][2]["$tx"]
    # A cap: the tagged form, the cap as maxFee, $r.tenant while copies are not all current (M3).
    assert tx["$i"]["owner"]["tenant"] == {"id": TENANT, "version": 2, "maxFee": "105"}
    assert tx["$r"] == {"tenant": TENANT}


def test_switch_off_refusal_of_a_self_added_tag_is_sent_once_more_untagged(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    net.ledger_replies = [_reject("Tenants - a key with a spending policy cannot send a tenant-tagged transfer")]
    result = _auto(_client())
    assert len(net.posts) == 2
    assert "tenant" in net.posts[0][2]["$tx"]["$i"]["owner"]
    assert "tenant" not in net.posts[1][2]["$tx"]["$i"]["owner"]
    assert result.tenant is None


def test_switch_on_the_first_refusal_is_raised_and_a_named_tenancy_is_never_retried(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    first = "Tenants - this tenant is out of credits (shard float 0, this operation costs 3): its operations stop"
    net.ledger_replies = [_reject(first), _reject("Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)")]
    with pytest.raises(LedgerRejection) as excinfo:
        _auto(_client())
    assert excinfo.value.message == first
    assert len(net.posts) == 2
    net.posts.clear()
    net.ledger_replies = [_reject("Tenants - a tenant-tagged transfer cannot be held for co-signing yet")]
    with pytest.raises(LedgerRejection):
        _send(_client())
    assert len(net.posts) == 1


def test_no_cap_fills_in_no_bound_and_a_cap_is_passed_through(monkeypatch):
    """Cap optional (Adam 2026-11-30): no cap, no maxFee (the ledger's own limit applies); a cap goes through as
    maxFee; below the quote, refused before signing."""
    dear = _master(feeConfig={"version": 2, "shards": 4, "rates": {"transfer": {"bps": 500, "flat": "5"}}})
    net = Network(monkeypatch, {TENANT: dear, ID: _member_m(dear)})
    _auto(_client())
    assert "maxFee" not in net.posts[0][2]["$tx"]["$i"]["owner"]["tenant"]
    _auto(_client(), max_tenant_fee="600")
    assert net.posts[1][2]["$tx"]["$i"]["owner"]["tenant"]["maxFee"] == "600"
    with pytest.raises(VarnirError) as excinfo:
        _auto(_client(), max_tenant_fee="504")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert len(net.posts) == 2


def test_a_sub_member_with_no_cap_carries_parent_version_and_r_parent(monkeypatch):
    sub = _master(parentId=PARENT)
    net = Network(monkeypatch, {TENANT: sub, PARENT: _master(PARENT), ID: _member_m(sub)})
    _auto(_client())
    tx = net.posts[0][2]["$tx"]
    assert tx["$i"]["owner"]["tenant"] == {"version": 2, "parentVersion": 2}
    assert tx["$r"] == {"parent": PARENT}


def test_a_switch_off_refusal_after_a_transport_failure_is_never_retried_untagged(monkeypatch):
    """The double-send guard: the first node may have committed the tagged send before it dropped the reply."""
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    net.ledger_replies = [
        urllib.error.URLError("connection reset"),
        _reject("Tenants - a key with a spending policy cannot send a tenant-tagged transfer"),
    ]
    with pytest.raises(LedgerRejection) as excinfo:
        _auto(_client(), max_tenant_fee="200")
    assert excinfo.value.after_transport_failure
    assert all("tenant" in p[2]["$tx"]["$i"]["owner"] for p in net.posts), "no untagged retry"


def test_a_switch_off_refusal_is_remembered_for_the_same_tm_and_a_changed_tm_ends_it(monkeypatch):
    master = _master()
    member = _member_m(master)
    net = Network(monkeypatch, {TENANT: master, ID: member})
    off = "Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"
    net.ledger_replies = [_reject(off)]
    client = _client()
    _auto(client)
    assert len(net.posts) == 2
    reads_before = len(net.reads)
    _auto(client)
    assert len(net.posts) == 3
    assert "tenant" not in net.posts[2][2]["$tx"]["$i"]["owner"], "straight to untagged"
    assert all(payload == {"$streams": [ID, f"{ID}:stream"]} for _n, payload in net.reads[reads_before:]), "no tenancy read"
    member["tm"]["issued"] = 2  # a new membership record ends the memory
    net.ledger_replies = [_reject(off)]
    _auto(client)
    assert "tenant" in net.posts[3][2]["$tx"]["$i"]["owner"], "tagged again"


def test_the_switch_turned_on_during_the_memory_is_sent_tagged_in_the_same_call(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    off = "Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"
    net.ledger_replies = [_reject(off)]
    client = _client()
    _auto(client)
    assert len(net.posts) == 2, "the switch is off: tagged, then untagged; remembered"
    # The switch is turned on: the untagged send is refused "name its shard", then sent tagged in the same call.
    net.ledger_replies = [_reject("Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)")]
    result = _auto(client)
    assert len(net.posts) == 4
    assert "tenant" not in net.posts[2][2]["$tx"]["$i"]["owner"]
    assert "tenant" in net.posts[3][2]["$tx"]["$o"], "the in-call retry is tagged"
    assert result.tenant is not None
    _auto(client)
    assert "tenant" in net.posts[4][2]["$tx"]["$o"], "the memory is cleared: the next send is tagged"


_OFF = "Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"
_SHARD = "Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"


def _remembering(monkeypatch):
    """A member client whose switch-off refusal is remembered (tagged refused with the switch off, untagged accepted)."""
    master = _master()
    member = _member_m(master)
    net = Network(monkeypatch, {TENANT: master, ID: member})
    net.ledger_replies = [_reject(_OFF)]
    client = _client()
    _auto(client)
    assert client._tag_free_off is not None
    net.posts.clear()
    net.reads.clear()
    return net, client, member


def test_a_cap_skips_the_switch_off_memory(monkeypatch):
    net, client, _ = _remembering(monkeypatch)
    result = _auto(client, max_tenant_fee="200")
    assert len(net.posts) == 1
    assert net.posts[0][2]["$tx"]["$i"]["owner"]["tenant"] == {"id": TENANT, "version": 2, "maxFee": "200"}
    assert result.tenant is not None


def test_the_double_send_guard_under_the_memory(monkeypatch):
    net, client, _ = _remembering(monkeypatch)
    net.ledger_replies = [urllib.error.URLError("connection reset"), _reject(_SHARD)]
    with pytest.raises(LedgerRejection) as excinfo:
        _auto(client)
    assert excinfo.value.after_transport_failure
    assert "name its shard" in excinfo.value.message
    bodies = {p[1] for p in net.posts}
    assert len(bodies) == 1, "one untagged transaction (to the node that dropped it, then the next), no second send"
    assert all("tenant" not in p[2]["$tx"]["$o"] for p in net.posts), "no tagged send"
    assert client._tag_free_off is None, "the memory is cleared"


def test_the_fresh_read_finding_no_tenancy_raises_the_refusal(monkeypatch):
    net, client, member = _remembering(monkeypatch)

    def left():
        member["tm"].pop("m")  # the member left meanwhile
        return _reject(_SHARD)

    net.ledger_replies = [left]
    with pytest.raises(LedgerRejection) as excinfo:
        _auto(client)
    assert "name its shard" in excinfo.value.message
    assert len(net.posts) == 1, "no second send"


def test_no_memory_an_untagged_refusal_naming_the_shard_is_raised_with_no_rebuild(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    _auto(_client())
    reads_for_one_send = len(net.reads)
    net.reads.clear()
    net.posts.clear()
    net.ledger_replies = [_reject(_SHARD)]
    with pytest.raises(LedgerRejection) as excinfo:
        _auto(_client())
    assert "name its shard" in excinfo.value.message
    assert len(net.posts) == 1
    assert len(net.reads) == reads_for_one_send, "no fresh read: nothing was remembered"
    assert "tenant" not in net.posts[0][2]["$tx"]["$o"]


def test_the_memory_key_is_taken_per_call(monkeypatch):
    """No shared last-tm field: the key remembered is the tm of the call that saw the refusal."""
    net, client, member = _remembering(monkeypatch)
    assert client._tag_free_off[1] == json.dumps(member["tm"], sort_keys=True)
    assert not hasattr(client, "_last_own_tm")


def test_a_member_whose_tenancy_config_cannot_be_built_is_sent_untagged(monkeypatch):
    master = _master(feeConfig={"version": 2, "shards": 4, "priority": {ID: 3}, "rates": {"transfer": {"bps": 100, "flat": "5"}}})
    net = Network(monkeypatch, {TENANT: master, ID: _member_m(master)})
    _auto(_client())
    assert len(net.posts) == 1
    assert "tenant" not in net.posts[0][2]["$tx"]["$i"]["owner"]
