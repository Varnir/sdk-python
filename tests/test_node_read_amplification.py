"""Spec rule 8: a body inside the 8 MB cap must not cost far more than 8 MB to parse."""

from __future__ import annotations

import threading
import time
import tracemalloc

import pytest

from varnir.node_read import MAX_VALUES, read_streams_from_nodes

SID = "a" * 64
NODES = [f"http://node{n}.test" for n in range(1, 5)]
MB = 1024 * 1024


def _reply(filler):
    return '[{"_id":"%s","_rev":"3-aa","n":%s},{"_id":"%s:stream","_rev":"1-m","umid":"u"}]' % (SID, filler, SID)


def _read(monkeypatch, text):
    monkeypatch.setattr("varnir.transport._request", lambda url, *, body=None, timeout=0, _t=text: _t)
    return read_streams_from_nodes(NODES, [SID], quorum=2, timeout=60)[SID]


def _peak(monkeypatch, text):
    tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        result = _read(monkeypatch, text)
        return result, tracemalloc.get_traced_memory()[1] - base
    finally:
        tracemalloc.stop()


SHAPES = {
    "numbers": lambda: "[" + "1," * (4 * MB - 1000) + "1]",
    "empty_arrays": lambda: "[" + "[]," * (2 * MB) + "[]]",
    "object_keys": lambda: "{" + ",".join('"%d":1' % i for i in range(600_000)) + "}",
}


@pytest.mark.parametrize("shape", list(SHAPES))
def test_tiny_value_body_gives_no_answer_and_bounded_memory(monkeypatch, shape):
    text = _reply(SHAPES[shape]())
    assert len(text) <= 8 * MB
    result, peak = _peak(monkeypatch, text)
    assert not result.ok
    assert f"more than {MAX_VALUES} values" in result.reason
    # Loose bound: 4 nodes x (body + a budget-sized tree). Unbudgeted, empty_arrays alone is ~4x this.
    assert peak < 4 * (len(text) + 100 * MB), peak


@pytest.mark.parametrize(
    "hostile",
    [
        '"' + '\\"' * 2_000_000,  # opening quote, never closed, long escape run
        "[" + '"' + "a" * (8 * MB - 10),  # unterminated string, 8 MB
        "[" + "1" * (8 * MB - 10),  # one very long digit run
        "[" * (8 * MB - 10),  # deep brackets
        "[" + '"\\' * (2 * MB),  # 4 MB of backslash-quote pairs never closing
    ],
    ids=["escape_run", "unterminated", "digit_run", "deep_brackets", "backslash_quotes"],
)
def test_budget_scan_is_linear_on_hostile_input(monkeypatch, hostile):
    start = time.monotonic()
    result = _read(monkeypatch, hostile)
    assert time.monotonic() - start < 1.0
    assert not result.ok


ESCAPE_BODIES = {
    "quote_escapes": lambda: '"' + '\\"' * (4 * MB),
    "backslash_pairs": lambda: '"' + "\\\\" * (4 * MB),
    "lone_escapes": lambda: '"' + 'a\\' * (4 * MB),
}


@pytest.mark.parametrize("shape", list(ESCAPE_BODIES))
def test_budget_scan_memory_does_not_grow_with_escapes(shape):
    from varnir.node_read import _exceeds_value_budget

    text = ESCAPE_BODIES[shape]()
    tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        _exceeds_value_budget(text)
        growth = tracemalloc.get_traced_memory()[1] - base
    finally:
        tracemalloc.stop()
    assert growth < 64 * MB, growth  # the regex scan held 450-520 MB here


def test_four_hostile_8mb_bodies_return_before_the_deadline(monkeypatch):
    text = '"' + '\\"' * (4 * MB - 10)
    start = time.monotonic()
    monkeypatch.setattr("varnir.transport._request", lambda url, *, body=None, timeout=0, _t=text: _t)
    result = read_streams_from_nodes(NODES, [SID], quorum=2, timeout=1)[SID]
    assert time.monotonic() - start < 1.3
    assert not result.ok


def _count(x):
    if isinstance(x, dict):
        return 1 + sum(1 + _count(v) for v in x.values())
    if isinstance(x, list):
        return 1 + sum(_count(v) for v in x)
    return 1


@pytest.mark.parametrize("slice_size", [1, 2, 3, 7, 64, 64 * 1024])
def test_scan_counts_exactly_what_json_builds_across_slice_boundaries(monkeypatch, slice_size):
    import json
    import random

    from varnir import node_read

    monkeypatch.setattr(node_read, "_SLICE", slice_size)
    rng = random.Random(slice_size)
    words = ['a"b', "\\", "x\\\\", 'q\\"q,{[', "", "12345", "é\n"]

    def gen(depth):
        r = rng.random()
        if depth > 3 or r < 0.4:
            return rng.choice([1, -2.5e10, True, None, 1234567, rng.choice(words)])
        if r < 0.7:
            return [gen(depth + 1) for _ in range(rng.randint(0, 4))]
        return {rng.choice(words) + str(i): gen(depth + 1) for i in range(rng.randint(0, 4))}

    for _ in range(60):
        doc = gen(0)
        text = json.dumps(doc, indent=rng.choice([None, 1]))
        k = _count(doc)
        monkeypatch.setattr(node_read, "MAX_VALUES", k)
        assert node_read._exceeds_value_budget(text) is False, text
        monkeypatch.setattr(node_read, "MAX_VALUES", k - 1)
        assert node_read._exceeds_value_budget(text) is True, text


def test_hostile_reads_do_not_leave_threads_behind(monkeypatch):
    before = threading.active_count()
    for _ in range(20):
        _read(monkeypatch, '"' + '\\"' * 500_000)
    assert threading.active_count() <= before + 1


def test_honest_state_of_200k_values_is_still_agreed(monkeypatch):
    result = _read(monkeypatch, _reply("[" + ",".join(str(i) for i in range(199_990)) + "]"))
    assert result.ok, result.reason
