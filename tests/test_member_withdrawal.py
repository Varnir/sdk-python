"""W2, the member-paid L1 withdrawal, and ``quote_tenant_fee``.

Ported from chain-client ``test/tenant-tag.test.ts`` (the W2 block). A member of a
tenancy names its shard UNSIGNED in ``$o.tenant`` with the fee bound
``$i.owner.tenant = {version, [parentVersion,] [maxFee]}``: never an ``id``, never
``$r.tenant``. The expected values here are computed independently of the SDK:
shard id = sha256(tenantId + "tenant.shard." + index), index = the priority map's
entry else the first 8 hex of sha256(sender id) mod shards, fee = floor(amount *
bps / 10000) + flat, and a sub-tenancy pays the parent's base plus its own overlay.
"""

from __future__ import annotations

import copy
import hashlib
import json
import urllib.error
from typing import Any, Dict, List

import pytest

from varnir import VarnirErrorCode
from varnir.client import TenantFeeQuote, VarnirClient
from varnir.entry_node import entry_node_order, tenant_entry_label
from varnir.errors import VarnirError
from varnir.tenant_tag import build_member_withdrawal, quote_member_fee, tenant_member_hash
from varnir.transport import LedgerRejection

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
TENANT = "a" * 64
SUB = "d" * 64
NODES = [f"https://node{n}-testnet.varnir.site" for n in (1, 2, 3, 4)]
L1_TO = "0x" + "ab" * 20
CT = "0" * 64
W_RATES = {"transfer": {"bps": 100, "flat": "5"}, "withdrawal": {"bps": 200, "flat": "7"}}
OFF = "Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"
NAME_SHARD = "Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _shard(tenant_id: str, sender: str, shards: int) -> str:
    return _h(f"{tenant_id}tenant.shard.{int(_h(sender)[:8], 16) % shards}")


def _master(tenant_id: str = TENANT, **extra: Any) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "_id": tenant_id,
        "_rev": "5-0",
        "kind": "varnir.tenant",
        "tenantId": tenant_id,
        "suspended": False,
        "signing": {"mode": "membership"},
        "feeConfig": {"version": 2, "shards": 4, "rates": copy.deepcopy(W_RATES)},
    }
    doc.update(extra)
    return doc


def _sub(**extra: Any) -> Dict[str, Any]:
    return _master(
        SUB,
        parentId=TENANT,
        feeConfig={"version": 7, "shards": 2, "rates": {"withdrawal": {"bps": 30, "flat": "1"}}},
        **extra,
    )


def _member(master: Dict[str, Any], with_m: bool = True) -> Dict[str, Any]:
    tm: Dict[str, Any] = {"h": tenant_member_hash(master, ID), "issued": 1}
    if with_m:
        tm["m"] = master["tenantId"]
    return {"_id": ID, "_rev": "9-0", "tm": tm}


def _plain() -> Dict[str, Any]:
    return {
        "$contract": CT,
        "$namespace": "varnir",
        "$entry": "sign",
        "$i": {"owner": {"$stream": ID, "network": "SEP", "token": "#native", "amount": "10000", "to": L1_TO}},
        "$r": {},
        "$expire": 1_800_000_000_000,
    }


def _build(**over: Any) -> Dict[str, Any]:
    args: Dict[str, Any] = dict(
        tx=_plain(), from_identity=ID, amount="10000", tenant_id=TENANT, master=_master(), sender_state=_member(_master())
    )
    args.update(over)
    return build_member_withdrawal(**args)


def _code(fn) -> VarnirErrorCode:
    with pytest.raises(VarnirError) as excinfo:
        fn()
    return excinfo.value.code


# ---- the builder ----


def test_the_shard_is_named_unsigned_with_a_bound_and_no_id_and_the_withdrawal_fee_is_quoted():
    plain = _plain()
    built = _build(tx=plain)
    shard = _shard(TENANT, ID, 4)
    tx = built["tx"]
    assert tx["$i"]["owner"] == {**plain["$i"]["owner"], "tenant": {"version": 2}}
    assert tx["$o"] == {"tenant": {"$stream": shard}}
    assert "tenant" not in tx["$i"], "no $i.tenant: no tenant key signs a member-paid withdrawal"
    assert tx["$r"] == {}, "no $r.tenant"
    # rates.withdrawal: floor(10000 * 200 / 10000) + 7 = 207 (not the transfer rate's 105).
    assert built["quote"] == {"fee": "207", "total": "10207"}
    assert built["shardId"] == shard
    assert built["entryLabel"] == TENANT
    assert plain == _plain(), "the input tx is not changed"
    # Key order is the signed bytes: $o after $r, $expire last (the reference stamps it at signing).
    assert list(tx) == ["$contract", "$namespace", "$entry", "$i", "$r", "$o", "$expire"]
    assert list(tx["$i"]["owner"])[-1] == "tenant"


def test_the_fee_rounds_down_and_a_priority_shard_is_used():
    master = _master(feeConfig={"version": 3, "shards": 4, "priority": {ID: 257}, "rates": {"withdrawal": {"bps": 33, "flat": "2"}}})
    built = _build(amount="12345", master=master, sender_state=_member(master))
    # floor(12345 * 33 / 10000) = floor(40.7385) = 40, + 2 flat.
    assert built["quote"] == {"fee": "42", "total": "12387"}
    assert built["shardId"] == _h(f"{TENANT}tenant.shard.257")
    assert built["tx"]["$i"]["owner"]["tenant"] == {"version": 3}


def test_a_cap_is_signed_as_max_fee_and_one_below_the_quote_is_refused():
    assert _build(max_fee="207")["tx"]["$i"]["owner"]["tenant"] == {"version": 2, "maxFee": "207"}
    with pytest.raises(VarnirError) as excinfo:
        _build(max_fee="206")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "fee of 207 on this withdrawal, above the 206 agreed" in excinfo.value.message
    assert _code(lambda: _build(max_fee="2.5")) is VarnirErrorCode.VALIDATION


def test_no_withdrawal_rate_is_fee_zero_and_a_cap_of_zero_is_valid():
    master = _master(feeConfig={"version": 2, "shards": 4, "rates": {"transfer": {"bps": 100, "flat": "5"}}})
    free = _build(master=master, sender_state=_member(master))
    assert free["quote"] == {"fee": "0", "total": "10000"}
    assert "tenant" in free["tx"]["$o"], "the shard is still named"
    zero = _build(master=master, sender_state=_member(master), max_fee="0")
    assert zero["tx"]["$i"]["owner"]["tenant"] == {"version": 2, "maxFee": "0"}
    assert _code(lambda: _build(max_fee="0")) is VarnirErrorCode.VALIDATION, "a fee that rose above a cap of 0"


def test_a_sub_tenancy_signs_parent_version_and_r_parent_and_pays_base_plus_overlay():
    sub = _sub()
    built = _build(tenant_id=SUB, master=sub, parent=_master(), sender_state=_member(sub))
    assert built["tx"]["$i"]["owner"]["tenant"] == {"version": 7, "parentVersion": 2}
    assert built["tx"]["$r"] == {"parent": TENANT}
    # base: the parent's withdrawal rate 200 bps + 7 = 207; overlay: 30 bps of 10000 = 30, + 1 = 31.
    assert built["quote"] == {"base": "207", "overlay": "31", "fee": "238", "total": "10238"}
    assert built["shardId"] == _shard(SUB, ID, 2)
    assert built["entryLabel"] == TENANT
    assert list(built["tx"])[-1] == "$expire"


def test_the_builder_refuses_like_the_transfer_builder():
    sub = _sub()
    assert _code(lambda: _build(tenant_id=SUB, master=sub, sender_state=_member(sub))) is VarnirErrorCode.NOT_FOUND
    assert _code(lambda: _build(master=_master(signing={"mode": "live"}))) is VarnirErrorCode.TENANT_NEEDS_GATEWAY
    assert _code(lambda: _build(sender_state={})) is VarnirErrorCode.TENANT_NOT_MEMBER
    assert _code(lambda: _build(master=_master(revokedBefore=5))) is VarnirErrorCode.TENANT_NOT_MEMBER
    assert _code(lambda: _build(amount="0")) is VarnirErrorCode.VALIDATION
    assert _code(lambda: _build(tenant_id="nope")) is VarnirErrorCode.VALIDATION
    assert _code(lambda: _build(master=_master(kind="other"))) is VarnirErrorCode.NOT_FOUND


def test_quote_member_fee_prices_either_op():
    assert quote_member_fee(_master(), None, "transfer", "10000") == {"fee": "105"}
    assert quote_member_fee(_master(), None, "withdrawal", "10000") == {"fee": "207"}
    assert quote_member_fee(_sub(), _master(), "withdrawal", "10000") == {"base": "207", "overlay": "31", "fee": "238"}


# ---- send() to L1 against stubbed nodes ----


def _reject(message: str) -> Dict[str, Any]:
    return {"$umid": "umid-x", "$summary": {"total": 4, "vote": 0, "commit": 0, "errors": [message]}}


class Network:
    """Four ledger nodes holding ``streams``; ``reply(tx)`` answers a write (None = committed)."""

    def __init__(self, monkeypatch, streams: Dict[str, Dict[str, Any]]):
        self.streams = streams
        self.reads: List[Any] = []
        self.posts: List[tuple] = []
        self.reply = lambda _n, _tx: None
        self.writes = 0
        monkeypatch.setattr("varnir.transport._request", self._request)

    def _request(self, url: str, *, body, timeout):
        node = [n for n in NODES if url.startswith(n)][0]
        payload = json.loads(body)
        if url.endswith("/a/stream"):
            self.reads.append(payload["$streams"][0])
            out = []
            for sid in payload["$streams"]:
                bare = sid.split(":")[0]
                if bare in self.streams:
                    out.append({"_id": sid, "_rev": "1-0"} if sid.endswith(":stream") else self.streams[bare])
            return json.dumps(out)
        self.writes += 1
        self.posts.append((NODES.index(node), payload["$tx"]))
        answer = self.reply(self.writes, payload["$tx"])
        if isinstance(answer, Exception):
            raise answer
        return json.dumps(answer or {"$umid": f"umid-{self.writes}", "$summary": {"total": 4, "vote": 4, "commit": 1}})


def _client(checked: List[str]) -> VarnirClient:
    client = VarnirClient(identity=ID, private_key=KEY)
    client._assert_within_available = lambda _n, _t, raw, _a: checked.append(raw)
    return client


def _withdraw(client: VarnirClient, **kw: Any):
    # 0.00000000000001 of an 18-decimals native coin = 10000 raw.
    return client.send(chain="sep", to=L1_TO, amount="0.00000000000001", settlement="l1", **kw)


def test_a_member_names_its_shard_enters_at_the_tenant_node_checks_amount_plus_fee_and_reports_the_quote(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    checked: List[str] = []
    result = _withdraw(_client(checked))
    assert len(net.posts) == 1
    node, tx = net.posts[0]
    shard = _shard(TENANT, ID, 4)
    assert tx["$entry"] == "sign"
    assert tx["$i"]["owner"]["tenant"] == {"version": 2}
    assert tx["$o"] == {"tenant": {"$stream": shard}}
    assert tx["$r"] == {}
    assert isinstance(tx["$expire"], int)
    assert checked == ["10207"], "the advisory balance check counts the tenancy fee"
    assert result.tenant is not None
    assert result.tenant.shard_id == shard
    assert result.tenant.quote == {"fee": "207", "total": "10207"}
    assert result.settled_on == "l1"
    assert node == NODES.index(entry_node_order(NODES, tenant_entry_label(TENANT))[0])


def test_max_tenant_fee_bounds_the_withdrawal_fee_and_a_transfer_sized_cap_is_refused_before_signing(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    _withdraw(_client([]), max_tenant_fee="300")
    assert net.posts[0][1]["$i"]["owner"]["tenant"] == {"version": 2, "maxFee": "300"}, "no id: still member-paid"
    # 105 is the transfer quote: it does not cover this withdrawal's 207.
    with pytest.raises(VarnirError) as excinfo:
        _withdraw(_client([]), max_tenant_fee="105")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "fee of 207 on this withdrawal, above the 105 agreed" in excinfo.value.message
    with pytest.raises(VarnirError) as bad:
        _withdraw(_client([]), max_tenant_fee="1e3")
    assert bad.value.code is VarnirErrorCode.VALIDATION
    assert len(net.posts) == 1, "nothing signed or sent after the first"


def test_a_cap_on_an_l1_send_by_a_hub_user_is_ignored(monkeypatch):
    net = Network(monkeypatch, {ID: {"_id": ID, "_rev": "1-0"}})
    result = _withdraw(_client([]), max_tenant_fee="0")
    assert len(net.posts) == 1
    assert "$o" not in net.posts[0][1]
    assert result.tenant is None


@pytest.mark.parametrize("name", ["no-record", "no-m", "stopped", "live", "own-stream-absent"])
def test_not_a_member_the_ledger_counts_sends_the_plain_withdrawal(monkeypatch, name):
    master = _master()
    streams: Dict[str, Any] = {TENANT: master, ID: _member(master)}
    if name == "no-record":
        streams[ID] = {"_id": ID, "_rev": "9-0"}
    elif name == "no-m":
        streams[ID] = _member(master, with_m=False)
    elif name == "stopped":
        streams[TENANT] = _master(suspended=True)
    elif name == "live":
        streams[TENANT] = _master(signing={"mode": "live"})
    elif name == "own-stream-absent":
        del streams[ID]
    net = Network(monkeypatch, streams)
    checked: List[str] = []
    result = _withdraw(_client(checked))
    assert len(net.posts) == 1
    tx = net.posts[0][1]
    assert "tenant" not in tx["$i"]["owner"]
    assert "$o" not in tx, "names no shard"
    assert result.tenant is None
    assert checked == ["10000"]


def test_switch_off_plain_once_then_remembered_then_switch_on_rebuilds_with_the_shard(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    client = _client([])
    net.reply = lambda _n, tx: _reject(OFF) if "$o" in tx else None
    first = _withdraw(client)
    assert len(net.posts) == 2
    assert "tenant" in net.posts[0][1]["$o"]
    assert "$o" not in net.posts[1][1], "then the plain withdrawal"
    assert first.tenant is None, "no tenancy fee was charged"
    assert client._tag_free_off is not None

    # Remembered: the next one is plain, and only this identity's own stream is read.
    net.posts.clear()
    net.reads.clear()
    _withdraw(client)
    assert len(net.posts) == 1
    assert "$o" not in net.posts[0][1]
    assert net.reads and all(sid == ID for sid in net.reads), "no tenancy read"

    # The switch then turned on: the plain one is refused "name its shard", the memory
    # cleared, and the withdrawal rebuilt with the shard in the same call.
    net.posts.clear()
    net.reply = lambda _n, tx: None if "$o" in tx else _reject(NAME_SHARD)
    third = _withdraw(client)
    assert len(net.posts) == 2
    assert "$o" not in net.posts[0][1]
    assert "tenant" in net.posts[1][1]["$o"]
    assert third.tenant is not None
    assert client._tag_free_off is None


def test_a_cap_does_not_skip_the_withdrawal_memory(monkeypatch):
    """Unlike a transfer, the capped withdrawal names no id either, so the switch-off memory applies to it too."""
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    client = _client([])
    net.reply = lambda _n, tx: _reject(OFF) if "$o" in tx else None
    _withdraw(client)
    net.posts.clear()
    _withdraw(client, max_tenant_fee="300")
    assert len(net.posts) == 1
    assert "$o" not in net.posts[0][1]


def test_switch_on_refuses_the_plain_retry_so_the_first_refusal_is_raised(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    net.reply = lambda _n, tx: _reject(OFF if "$o" in tx else NAME_SHARD)
    with pytest.raises(LedgerRejection) as excinfo:
        _withdraw(_client([]))
    assert "needs tag-free fees" in excinfo.value.message
    assert len(net.posts) == 2


def test_any_other_refusal_is_not_retried(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    net.reply = lambda _n, _tx: _reject("Part-Balance to low : 1 < 2")
    with pytest.raises(LedgerRejection):
        _withdraw(_client([]))
    assert len(net.posts) == 1


def test_after_a_transport_failure_there_is_never_a_plain_retry(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    net.reply = lambda n, _tx: urllib.error.URLError("connection reset") if n == 1 else _reject(OFF)
    with pytest.raises(LedgerRejection) as excinfo:
        _withdraw(_client([]))
    assert excinfo.value.after_transport_failure
    assert all("$o" in tx for _node, tx in net.posts), "never the plain withdrawal: the first may have committed"


def test_a_stale_memory_with_no_tenancy_on_the_fresh_read_raises_the_refusal_without_a_second_send(monkeypatch):
    master = _master()
    member = _member(master)
    net = Network(monkeypatch, {TENANT: master, ID: member})
    client = _client([])
    net.reply = lambda _n, tx: _reject(OFF) if "$o" in tx else None
    _withdraw(client)
    net.posts.clear()

    def left(_n, _tx):
        member["tm"].pop("m")  # the member left meanwhile
        return _reject(NAME_SHARD)

    net.reply = left
    with pytest.raises(LedgerRejection) as excinfo:
        _withdraw(client)
    assert "name its shard" in excinfo.value.message
    assert len(net.posts) == 1
    assert client._tag_free_off is None


def test_an_unreadable_tenancy_is_a_read_failure_naming_the_withdrawal(monkeypatch):
    master = _master()
    net = Network(monkeypatch, {TENANT: master, ID: _member(master)})
    real = net._request

    def tenancy_down(url, *, body, timeout):
        if url.endswith("/a/stream") and json.loads(body)["$streams"][0] == TENANT:
            raise urllib.error.URLError("down")
        return real(url, body=body, timeout=timeout)

    monkeypatch.setattr("varnir.transport._request", tenancy_down)
    with pytest.raises(VarnirError) as excinfo:
        _withdraw(_client([]))
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED
    assert "whether this withdrawal carries its tenancy fee is unknown" in excinfo.value.message
    assert net.posts == []


# ---- quote_tenant_fee ----


def test_quote_tenant_fee_quotes_both_ops_for_a_member_and_none_for_a_hub_sender(monkeypatch):
    master = _master()
    streams: Dict[str, Any] = {TENANT: master, ID: _member(master)}
    net = Network(monkeypatch, streams)
    reader = VarnirClient(identity=ID)  # a read client: quoting signs nothing
    assert reader.quote_tenant_fee(amount_raw="10000") == TenantFeeQuote(
        tenant_id=TENANT,
        shard_id=_shard(TENANT, ID, 4),
        transfer={"fee": "105"},
        withdrawal={"fee": "207"},
    )
    sub = _master(
        SUB, parentId=TENANT, feeConfig={"version": 7, "shards": 2, "rates": {"transfer": {"bps": 30, "flat": "1"}}}
    )
    streams[SUB] = sub
    streams[ID] = _member(sub)
    s = reader.quote_tenant_fee(amount_raw="10000")
    assert s is not None and s.tenant_id == SUB
    assert s.shard_id == _shard(SUB, ID, 2)
    assert s.transfer == {"base": "105", "overlay": "31", "fee": "136"}
    assert s.withdrawal == {"base": "207", "overlay": "0", "fee": "207"}
    streams[ID] = {"_id": ID, "_rev": "1-0"}
    assert reader.quote_tenant_fee(amount_raw="10000") is None
    with pytest.raises(VarnirError) as excinfo:
        reader.quote_tenant_fee(amount_raw="1.5")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert net.posts == [], "nothing signed or sent"


def test_quote_tenant_fee_ignores_the_switch_off_memory(monkeypatch):
    master = _master()
    Network(monkeypatch, {TENANT: master, ID: _member(master)})
    client = _client([])
    client._tag_free_off = (9e18, json.dumps(_member(master)["tm"], sort_keys=True))
    q = client.quote_tenant_fee(amount_raw="10000")
    assert q is not None and q.withdrawal == {"fee": "207"}
