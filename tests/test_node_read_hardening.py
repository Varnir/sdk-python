"""Hostile or slow nodes give NO answer; they never raise out of a read or hang it."""

from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from test_tenant_transfer import ID, TENANT, Network, _client, _master, _member, _send
from varnir import VarnirErrorCode, tenant_tag
from varnir.entry_node import entry_node_order, send_to_stream_node
from varnir.errors import VarnirError
from varnir.node_read import canonical_sorted_json, read_streams_from_nodes
from varnir.tenant_tag import shards_synced

NODES = [f"http://node{n}.test" for n in range(1, 5)]
SID = "a" * 64


def _honest():
    return json.dumps(
        [{"_id": SID, "_rev": "1-0", "x": 1}, {"_id": f"{SID}:stream", "_rev": "1-0", "umid": "u"}]
    )


def test_a_deeply_nested_reply_from_one_node_is_no_answer_not_an_exception(monkeypatch):
    def fake(url, *, body, timeout):
        return "[" * 100000 if url.startswith(NODES[0]) else _honest()

    monkeypatch.setattr("varnir.transport._request", fake)
    got = read_streams_from_nodes(NODES, [SID], quorum=2, timeout=2)[SID]
    assert got.ok and got.doc["x"] == 1


def test_a_state_nested_past_the_depth_limit_gives_no_answer(monkeypatch):
    deep = {"_id": SID, "_rev": "1-0", "d": json.loads("[" * 600 + "]" * 600)}

    def fake(url, *, body, timeout):
        return json.dumps([deep]) if url.startswith(NODES[0]) else _honest()

    monkeypatch.setattr("varnir.transport._request", fake)
    got = read_streams_from_nodes(NODES, [SID], quorum=2, timeout=2)[SID]
    assert got.ok and got.doc["x"] == 1
    with pytest.raises(ValueError):
        canonical_sorted_json(json.loads("[" * 600 + "]" * 600))


def test_a_node_trickling_bytes_is_cut_off_at_the_total_deadline():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                return

            def trickle(c=conn):
                try:
                    c.recv(65536)
                    c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[")
                    while not stop.is_set():
                        time.sleep(0.1)  # each gap is far below the socket timeout
                        c.sendall(b" ")
                except OSError:
                    pass

            threading.Thread(target=trickle, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    port = srv.getsockname()[1]
    try:
        started = time.monotonic()
        got = read_streams_from_nodes(
            [f"http://127.0.0.1:{port}"] * 3, [SID], quorum=2, timeout=0.6
        )[SID]
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        srv.close()
    assert not got.ok and "timed out" in got.reason
    assert elapsed < 1.5


def test_a_slow_node_among_honest_ones_does_not_block_the_quorum(monkeypatch):
    def fake(url, *, body, timeout):
        if url.startswith(NODES[0]):
            time.sleep(3)
        return _honest()

    monkeypatch.setattr("varnir.transport._request", fake)
    started = time.monotonic()
    got = read_streams_from_nodes(NODES, [SID], quorum=2, timeout=0.5)[SID]
    assert got.ok and time.monotonic() - started < 2


def test_the_entry_label_is_lower_cased_like_tenant_entry_label(monkeypatch):
    label = "ABCDEF" + "0" * 58
    seen = {}

    def fake(nodes, body, **_kw):
        seen["nodes"] = list(nodes)
        return {}

    monkeypatch.setattr("varnir.entry_node.send_to_any_node", fake)
    send_to_stream_node(NODES, "{}", label=label)
    assert seen["nodes"] == entry_node_order(NODES, label.lower())
    assert seen["nodes"] != entry_node_order(NODES, label)


def test_a_boolean_in_copy_synced_is_not_shard_index_one():
    master = {
        "shardsCreated": 2,
        "copySeq": 1,
        "copySynced": [0, True],
        "copyEpoch": tenant_tag.COPY_EPOCH,
        "copyValidUntil": 10**15,
    }
    assert shards_synced(master, now=1) is False
    master["copySynced"] = [0, 1]
    assert shards_synced(master, now=1) is True


def test_a_non_json_gateway_fallback_body_is_nothing_found(monkeypatch):
    net = Network(monkeypatch, {})
    net.down = {0, 1, 2, 3}

    def junk(_gateways, path, **_kw):
        return json.loads("<html>not json")

    monkeypatch.setattr("varnir.client.gateway_get", junk)
    with pytest.raises(VarnirError) as excinfo:
        _send(_client(node_read_gateway_fallback=True))
    assert excinfo.value.code is VarnirErrorCode.TENANT_READ_FAILED


def test_an_empty_parent_id_skips_the_read_and_is_not_found(monkeypatch):
    sub = _master(TENANT, parentId="")
    net = Network(monkeypatch, {TENANT: sub, ID: _member(sub)})
    with pytest.raises(VarnirError) as excinfo:
        _send(_client())
    assert excinfo.value.code is VarnirErrorCode.NOT_FOUND
    assert net.posts == []
