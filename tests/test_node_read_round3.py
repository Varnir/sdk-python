"""Round 3: resource release at the deadline, depth numbering, number identity, non-JSON literals."""

from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from varnir import node_read
from varnir.node_read import canonical_sorted_json, read_streams_from_nodes

SID = "a" * 64
NODES = [f"http://node{n}.test" for n in range(1, 5)]


def _reply(extra=""):
    return '[{"_id":"%s",%s"_rev":"1-0"},{"_id":"%s:stream","umid":"u"}]' % (SID, extra, SID)


def _read_with(monkeypatch, texts):
    def fake(url, *, body, timeout):
        return texts[NODES.index(url[: -len("/a/stream")])]

    monkeypatch.setattr("varnir.transport._request", fake)
    return read_streams_from_nodes(NODES, [SID], quorum=2, timeout=2)[SID]


def _wrap(n, inner):
    v = inner
    for _ in range(n):
        v = [v]
    return v


# --- depth numbering and caller-stack independence -------------------------
# [rev, umid, state] is level 0, state level 1, the value of field d level 2.


def test_empty_container_at_level_512_accepted_513_refused():
    assert canonical_sorted_json(["r", "u", {"d": _wrap(510, [])}])  # innermost [] at 512
    with pytest.raises(ValueError):
        canonical_sorted_json(["r", "u", {"d": _wrap(511, [])}])  # at 513


def test_scalar_at_level_512_accepted_513_refused():
    assert canonical_sorted_json(["r", "u", {"d": _wrap(510, 1)}])  # scalar at 512
    with pytest.raises(ValueError):
        canonical_sorted_json(["r", "u", {"d": _wrap(511, 1)}])  # scalar at 513


def test_depth_limit_does_not_depend_on_caller_stack():
    doc = ["r", "u", {"d": _wrap(510, [])}]

    def recurse(n):
        return canonical_sorted_json(doc) if n == 0 else recurse(n - 1)

    assert recurse(800)  # a recursive canonicaliser raises RecursionError here


# --- numbers -----------------------------------------------------------------


def _key(text):
    parsed = json.loads(
        text,
        parse_constant=node_read._refuse_constant,
        parse_int=lambda t: int(t) if len(t) <= 300 else float(t),
    )
    return canonical_sorted_json(parsed)


def test_number_spellings_give_one_key():
    assert _key("9007199254740993") == _key("9007199254740992")
    assert _key("0.1") == _key("0.10000000000000001")
    assert _key("-0") == _key("0") == _key("0.0") == "0"
    assert _key("1e0") == _key("1.0") == _key("1") == "1"
    assert _key("1E21") == "1e+21"
    assert _key("1e-7") == "1e-7"
    assert _key("123456789012345680000") == "123456789012345680000"


def test_overflow_number_silences_only_that_node(monkeypatch):
    texts = [_reply('"n":1e999,')] * 2 + [_reply()] * 2
    got = _read_with(monkeypatch, texts)
    assert got.ok and "n" not in got.doc


def test_huge_integer_literal_is_per_id_silence_not_reply_failure(monkeypatch):
    texts = [_reply('"n":' + "9" * 5000 + ",")] * 2 + [_reply()] * 2
    got = _read_with(monkeypatch, texts)
    assert got.ok and "n" not in got.doc
    # The huge-number nodes agreeing with each other must not carry a quorum.
    got = _read_with(monkeypatch, [_reply('"n":' + "9" * 5000 + ",")] * 2 + ["[]", "x"])
    assert not got.ok


@pytest.mark.parametrize("lit", ["NaN", "Infinity", "-Infinity"])
def test_non_json_literals_silence_the_whole_reply(monkeypatch, lit):
    bad = _reply(f'"n":{lit},')
    assert _read_with(monkeypatch, [bad] * 2 + [_reply()] * 2).ok
    assert not _read_with(monkeypatch, [bad, bad, "[]", "x"]).ok


def test_duplicate_keys_last_wins(monkeypatch):
    got = _read_with(monkeypatch, [_reply('"n":1,"n":2,')] * 4)
    assert got.ok and got.doc["n"] == 2


# --- the returned doc is what was compared -----------------------------------


def test_returned_doc_holds_the_agreed_double_not_one_nodes_raw_integer(monkeypatch):
    first = _reply('"n":9007199254740993,')
    other = _reply('"n":9007199254740992,')
    got = _read_with(monkeypatch, [first, other, other, "[]"])
    assert got.ok and got.doc["n"] == 9007199254740992
    again = _read_with(monkeypatch, [other, first, other, "[]"])
    assert again.doc == got.doc


def test_returned_doc_equals_the_state_rebuilt_from_the_key(monkeypatch):
    text = _reply('"n":9007199254740993,"f":0.10000000000000001,"z":-0,"a":[1.0,{"k":1e2}],')
    got = _read_with(monkeypatch, [text] * 4)
    assert got.ok
    key = canonical_sorted_json(["1-0", "u", got.doc])
    assert got.doc == json.loads(key)[2]
    assert got.doc["n"] == 9007199254740992 and got.doc["z"] == 0 and got.doc["a"] == [1, {"k": 100}]


# --- resource release at the deadline ----------------------------------------


class _EndlessServer:
    """Streams bytes forever on every connection; counts client-side closes."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(128)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.closed = 0
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._pump, args=(conn,), daemon=True).start()

    def _pump(self, c):
        chunk = b" " * 65536
        try:
            c.settimeout(2)
            c.recv(65536)
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[")
            while not self.stop.is_set():
                c.sendall(chunk)
                time.sleep(0.001)
        except OSError:
            with self.lock:
                self.closed += 1
        finally:
            c.close()


def _rss_mb():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * 4096 / 1e6


def test_endless_body_node_cannot_grow_threads_or_memory_across_reads():
    server = _EndlessServer()
    reads, timeout = 50, 0.15
    try:
        # warm up so thread/RSS baselines include the server's own machinery
        read_streams_from_nodes([f"http://127.0.0.1:{server.port}"] * 3, [SID], quorum=2, timeout=timeout)
        time.sleep(0.4)
        base_threads = threading.active_count()
        rss0 = _rss_mb()
        for _ in range(reads):
            started = time.monotonic()
            got = read_streams_from_nodes(
                [f"http://127.0.0.1:{server.port}"] * 3, [SID], quorum=2, timeout=timeout
            )[SID]
            assert not got.ok
            assert time.monotonic() - started < timeout + 0.5
        time.sleep(0.5)  # let aborted workers finish
        # Without teardown this is ~ reads * 6 live threads (client + server side).
        assert threading.active_count() <= base_threads + 12, threading.active_count() - base_threads
        assert _rss_mb() - rss0 < 150  # growth proportional to N would be GBs
        assert server.closed >= reads * 3 * 0.9  # the client tore the connection down
    finally:
        server.stop.set()
        server.srv.close()


def test_body_over_8mb_is_refused_and_reading_stops():
    from varnir import transport

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        try:
            while True:
                c.sendall(b" " * 65536)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    transport._local.exchange = transport.Exchange(time.monotonic() + 30)
    try:
        with pytest.raises(ValueError):
            transport._request(f"http://127.0.0.1:{port}/a/stream", body=b"{}", timeout=5)
    finally:
        del transport._local.exchange
        srv.close()
    assert transport.MAX_BODY_BYTES == 8 * 1024 * 1024
