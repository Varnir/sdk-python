"""Cross-language conformance for tenant-tagged transfers and quorum node reads.

``tests/vectors/tenant-tag.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-tenant-tag.ts`` (run instructions in its header). The
spec is the tenant-tag and node-reads port spec section 5.

* ``builds[]``: ``build_membership_transfer`` must produce the same ``$tx`` key
  order (the signed bytes), ``canonicalTx``, ``shardId``, ``quote`` and
  ``entryLabel``, or refuse with the same code.
* ``nodeReads[]``: ``read_streams_from_nodes`` fed the scripted per-node answers
  through the transport seam must send the same request body and reach the same
  ``ok`` and ``doc``.
"""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path

import pytest

from varnir.errors import VarnirError
from varnir.node_read import canonical_sorted_json, read_streams_from_nodes
from varnir.tenant_tag import (
    fee_bound_shape,
    build_membership_transfer,
    identity_tenancy,
    is_switch_off_tag_refusal,
    membership_tenancy_id,
    proposal_escrow_shard,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "tenant-tag.json").read_text())

NODES = [f"http://node{n}.test" for n in range(1, 5)]


def _install_nodes(monkeypatch, answers):
    """Each node's scripted behaviour, behind the single-request seam."""
    seen = []

    def fake_request(url, *, body, timeout):
        seen.append((url, body))
        node = NODES.index(url[: -len("/a/stream")])
        answer = answers[node]
        kind = answer["kind"]
        if kind == "transport":
            raise urllib.error.URLError("connection refused")
        if kind == "timeout":
            raise TimeoutError("timed out")
        if kind in ("body", "raw") and answer["status"] >= 400:
            raise urllib.error.HTTPError(url, answer["status"], "refused", {}, None)
        if kind == "raw":
            return answer["text"]
        return json.dumps(answer["body"])

    monkeypatch.setattr("varnir.transport._request", fake_request)
    return seen


def test_every_vector_case_is_driven():
    """Exact guards: a regenerated file with fewer (or more) cases must fail
    here, not silently shrink the suite."""
    assert len(VECTORS["nodeReads"]) == 69
    assert len([c for c in VECTORS["nodeReads"] if c["quorum"] == 1]) == 20
    assert len([c for c in VECTORS["nodeReads"] if c["quorum"] >= 2]) == 49
    assert len(VECTORS["builds"]) == 28
    assert len({c["name"] for c in VECTORS["nodeReads"]}) == 69
    assert len({c["name"] for c in VECTORS["builds"]}) == 28
    assert len(VECTORS["identityTenancy"]) == 28
    assert len([c for c in VECTORS["identityTenancy"] if c["expected"]["tenantId"] is not None]) == 4
    assert len(VECTORS["switchOffRefusals"]) == 8
    assert len(VECTORS["escrowShards"]) == 7
    assert len(VECTORS["feeShapes"]) == 13
    assert len([c for c in VECTORS["feeShapes"] if c["expected"].get("error") == "VALIDATION"]) == 2


@pytest.mark.parametrize("case", VECTORS["nodeReads"], ids=lambda c: c["name"])
def test_node_reads_match_typescript(case, monkeypatch):
    seen = _install_nodes(monkeypatch, case["answers"])
    results = read_streams_from_nodes(NODES, case["ids"], quorum=case["quorum"], timeout=0.02)

    want_requests = case["expected"].get("requests")
    if want_requests is not None:
        # Single node: exactly these requests, in this order; other nodes are never asked.
        assert [(NODES.index(u[: -len("/a/stream")]) + 1, json.loads(b)) for u, b in seen] == [
            (r["node"], r["body"]) for r in want_requests
        ]
        for _u, b in seen:
            assert not b.decode().count(" ")
    else:
        assert len(seen) == 4
        for url, body in seen:
            assert url.endswith("/a/stream")
            assert json.loads(body) == case["expected"]["requestBody"]
            # Same bytes, not just the same data: every id followed by its :stream id.
            assert body.decode() == json.dumps(case["expected"]["requestBody"], separators=(",", ":"))
    for stream_id, want in case["expected"]["result"].items():
        got = results[stream_id]
        assert got.ok is want["ok"], got.reason
        if want["ok"]:
            assert canonical_sorted_json(got.doc) == canonical_sorted_json(want["doc"])
        else:
            assert got.doc is None
            assert got.reason


@pytest.mark.parametrize("case", VECTORS["builds"], ids=lambda c: c["name"])
def test_builds_match_typescript(case):
    i = case["input"]
    kwargs = dict(
        crypto_transfer_id=i["cryptoTransferId"],
        namespace=i["namespace"],
        from_identity=i["from"],
        to_identity=i["to"],
        network=i["network"],
        token=i["token"],
        amount=i["amount"],
        tenant_id=i["tenantId"],
        master=i["master"],
        parent=i.get("parent"),
        sender_state=i["senderState"],
        expire=i["expire"],
        now=i["now"],
        owner_extra=i.get("ownerExtra"),
        to_extra=i.get("toExtra"),
    )
    want = case["expected"]
    if "error" in want:
        with pytest.raises(VarnirError) as excinfo:
            build_membership_transfer(**kwargs)
        assert excinfo.value.code.value == want["error"]
        return

    got = build_membership_transfer(**kwargs)
    # The signed bytes: key order matters, so compare the insertion-order JSON.
    assert json.dumps(got["tx"], separators=(",", ":")) == json.dumps(want["tx"], separators=(",", ":"))
    assert canonical_sorted_json(got["tx"]) == want["canonicalTx"]
    assert got["shardId"] == want["shardId"]
    assert got["quote"] == want["quote"]
    assert got["entryLabel"] == want["entryLabel"]


@pytest.mark.parametrize("case", VECTORS["identityTenancy"], ids=lambda c: c["name"])
def test_identity_tenancy_matches_typescript(case):
    i = case["input"]
    assert membership_tenancy_id(i["senderState"]) == case["expected"]["membershipTenancyId"]
    assert identity_tenancy(i["senderId"], i["senderState"], i["master"], i.get("parent")) == case["expected"]["tenantId"]


def test_switch_off_refusals_and_escrow_shards_match_typescript():
    for c in VECTORS["switchOffRefusals"]:
        assert is_switch_off_tag_refusal(c["message"]) is c["expected"], c["message"]
    for c in VECTORS["escrowShards"]:
        assert proposal_escrow_shard(c["proposal"]) == c["expected"], c["name"]


@pytest.mark.parametrize("case", VECTORS["feeShapes"], ids=lambda c: c["name"])
def test_fee_shapes_match_typescript(case):
    build = next(b for b in VECTORS["builds"] if b["name"] == case["build"])
    expected = case["expected"]
    tx = json.loads(json.dumps(build["expected"]["tx"]))
    try:
        shaped = fee_bound_shape(tx, case["quoteFee"], case.get("maxFee"))
    except VarnirError as error:
        assert error.code.value == expected["error"]
        return
    assert json.dumps(shaped, separators=(",", ":")) == json.dumps(expected["tx"], separators=(",", ":"))
    assert canonical_sorted_json(shaped) == expected["canonicalTx"]
