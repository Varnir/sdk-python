"""Cross-language conformance for read-after-write: reading back the streams
a committed transaction created, through lagging and failing gateways.

``tests/vectors/readback.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-readback.ts``. Each case replays scripted answers
through the single-request seam (``varnir.transport._request``), so the real
gateway walk runs: a ``transport`` answer raises ``URLError`` and the walk
fails over to the next gateway. Under Activeledger v5's P2P commit a lagging
node answers "Stream not found" for a stream that exists; a proposal behind
that must still be reported as held, and one that never appears must raise
OUTCOME_UNKNOWN (committed - never resend), not NOT_FOUND.
"""

from __future__ import annotations

import json
import re
import urllib.error
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List

import pytest

from varnir import VarnirErrorCode
from varnir.client import VarnirClient
from varnir.config import network_config
from varnir.errors import VarnirError

VECTORS = json.loads((Path(__file__).parent / "vectors" / "readback.json").read_text())
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
STREAM = re.compile(r"^https?://gate(\d)\.invalid/console/stream/([^/?]+)$")


def _run(monkeypatch: pytest.MonkeyPatch, case: Dict[str, Any]):
    queues: Dict[str, List[Dict[str, Any]]] = json.loads(json.dumps(case["answers"]))
    read_gateways: Dict[str, List[int]] = {}
    sent: List[str] = []

    def fake_request(url: str, *, body=None, timeout=None) -> str:
        if body is not None and b"$tx" in body:
            sent.append(url)
            return json.dumps({
                "$umid": case["umid"],
                "$summary": {"commit": 1},
                "$streams": {"new": [{"id": i} for i in case["created"]]},
            })
        match = STREAM.match(url)
        if match:
            stream_id = match.group(2)
            read_gateways.setdefault(stream_id, []).append(int(match.group(1)))
            queue = queues.get(stream_id) or [{"kind": "notFound"}]
            answer = queue.pop(0) if len(queue) > 1 else queue[0]
            if answer["kind"] == "transport":
                raise urllib.error.URLError("connection refused (simulated)")
            return json.dumps(answer["body"] if answer["kind"] == "doc" else {"error": "Stream not found"})
        return json.dumps({"tokens": {}})

    monkeypatch.setattr("varnir.transport._request", fake_request)
    monkeypatch.setattr(VarnirClient, "_created_stream_retry_delays", (0, 0, 0, 0, 0))
    config = replace(
        network_config("testnet"),
        gateways=[f"http://gate{i}.invalid" for i in range(case["gateways"])],
        ledger_nodes=["http://node.invalid"],
    )
    client = VarnirClient(identity="f" * 64, config=config, private_key=KEY)
    try:
        return client.transfer_on_ledger(chain="niles", amount="1.5", to_identity="f" * 64), None, read_gateways, sent
    except VarnirError as err:
        return None, err, read_gateways, sent


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_readback_matches_the_reference(monkeypatch, case):
    result, error, read_gateways, sent = _run(monkeypatch, case)
    expected = case["expected"]

    if expected["outcome"] == "OUTCOME_UNKNOWN":
        assert result is None, "an unknown outcome must not read as a completed transfer"
        assert error is not None and error.code == VarnirErrorCode.OUTCOME_UNKNOWN
        assert error.committed_umid == expected["committedUmid"]
        assert error.retryable is False
    else:
        assert error is None, error
        assert result.held is (expected["outcome"] == "held")
        assert (result.proposal.id if result.proposal else None) == expected.get("proposalId")

    for stream_id, count in expected["reads"].items():
        assert len(read_gateways.get(stream_id, [])) == count, stream_id
    assert read_gateways == {k: v for k, v in expected["readGateways"].items() if v}
    assert len(sent) == 1, "exactly one transaction, never a resend"
