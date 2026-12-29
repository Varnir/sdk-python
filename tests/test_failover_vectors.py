"""Cross-language conformance for node failover: this SDK's
``send_to_any_node`` must reach the same outcome as the TypeScript reference
for a scripted sequence of node answers.

``tests/vectors/failover.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-failover.ts``. Each case replays a list of answers
through the single-request seam (``varnir.transport._request``): a
``transport`` answer raises a ``URLError``, an ``unreadable`` answer returns
non-JSON text, and a ``body`` answer returns the JSON payload. The point of
``afterTransportFailure`` is the replay-crash hazard: a rejection that follows
a lost reply may mean an earlier node already committed, so the caller must
not treat it as a clean refusal safe to edit and retry.

Regenerate with (in the Varnir monorepo, which keeps the generators)::

    pnpm --filter @varnir/chain-client build
    cd <the TypeScript SDK's folder>
    cp ../sdk-python/tests/vectors/generate-failover.ts .gen-failover.mts   # top-level await needs ESM
    npx tsx .gen-failover.mts > ../sdk-python/tests/vectors/failover.json && rm .gen-failover.mts
"""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path
from typing import Any, Dict, Iterator

import pytest

from varnir import OrderLeg, VarnirClient
from varnir.errors import VarnirError
from varnir.transport import LedgerRejection, send_to_any_node

VECTORS = json.loads((Path(__file__).parent / "vectors" / "failover.json").read_text())


def _install_answers(monkeypatch: pytest.MonkeyPatch, answers: list[Dict[str, Any]]) -> list[str]:
    it: Iterator[Dict[str, Any]] = iter(answers)
    calls: list[str] = []

    def fake_request(url: str, *, body, timeout) -> str:
        calls.append(url)
        answer = next(it)
        kind = answer["kind"]
        if kind == "transport":
            raise urllib.error.URLError("connection refused")
        if kind == "unreadable":
            return answer.get("text", "<html>502</html>")
        return json.dumps(answer["body"])

    monkeypatch.setattr("varnir.transport._request", fake_request)
    return calls


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_failover_matches_typescript(case, monkeypatch):
    calls = _install_answers(monkeypatch, case["answers"])
    nodes = [f"http://node{n}.test" for n in range(len(case["answers"]))]
    expected = case["expected"]

    if expected["outcome"] == "committed":
        result = send_to_any_node(nodes, "{}")
        assert result.get("$umid") == expected["umid"]
    elif expected["outcome"] == "rejection":
        with pytest.raises(LedgerRejection) as excinfo:
            send_to_any_node(nodes, "{}")
        err = excinfo.value
        assert err.code.value == expected["code"]
        assert err.after_transport_failure == expected["afterTransportFailure"]
        assert err.prior_umid == expected["priorUmid"]
        assert err.umid == expected["umid"]
        if "errors" in expected:
            # null: the node gave no error, so the message is this SDK's own.
            assert err.errors == (expected["errors"] or [err.message])
            assert err.message == (expected["message"] or err.message)
    else:
        with pytest.raises(VarnirError) as excinfo:
            send_to_any_node(nodes, "{}")
        assert excinfo.value.code.value == expected["code"]
        assert excinfo.value.retryable is expected["retryable"]
    # Exactly as many node requests as the reference: a rejection stops the
    # loop, so its bytes are never replayed to the next node.
    assert len(calls) == expected["calls"]


@pytest.mark.parametrize("case", VECTORS["marketOrders"], ids=lambda c: c["name"])
def test_market_order_matches_typescript(case, monkeypatch):
    """After a lost reply, "already filled" can be about our own fill: a fill of the next order would pay twice."""
    calls = _install_answers(monkeypatch, case["answers"])
    monkeypatch.setattr("varnir._orders.gateway_get", lambda _gateways, _path, **_kw: case["book"])
    client = VarnirClient(identity="f" * 64, private_key="0x" + "11" * 32)
    expected = case["expected"]

    def fill():
        return client.market_order(give=OrderLeg(**case["give"]), want_network=case["wantNetwork"])

    if expected["outcome"] == "committed":
        assert fill().fills == [(expected["umid"], expected["orderHash"])]
    else:
        with pytest.raises(VarnirError) as excinfo:
            fill()
        err = excinfo.value
        if expected["outcome"] == "error":
            assert err.code.value == expected["code"]
            assert err.retryable is expected["retryable"]
            assert len(calls) == expected["calls"]
            return
        assert (err.code.value, err.after_transport_failure, err.message) == (
            expected["code"],
            expected["afterTransportFailure"],
            expected["message"],
        )
    assert len(calls) == expected["calls"]


@pytest.mark.parametrize("commit", ["many", "1.5", [1], {}, float("inf")])
def test_a_commit_that_is_no_number_is_an_unknown_outcome(commit, monkeypatch):
    calls = _install_answers(monkeypatch, [{"kind": "body", "body": {"$summary": {"commit": commit}}}] * 2)
    with pytest.raises(LedgerRejection) as excinfo:
        send_to_any_node(["http://node0.test", "http://node1.test"], "{}")
    assert excinfo.value.after_transport_failure is True
    assert len(calls) == 1
