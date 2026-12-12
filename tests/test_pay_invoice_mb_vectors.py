"""Cross-language conformance for M-B: a tenancy member's invoice payment with tag-free tenancy fees on
(the held-fee decision for policy members).

``tests/vectors/pay-invoice-mb.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-pay-invoice-mb.ts`` (format: ``tests/vectors/README-pay-invoice.md``). Exact counts:
approvals 15, switchReads 17, proposals 8, confirms 14.
"""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path

import pytest

from varnir import VarnirClient, VarnirError
from varnir.client import LedgerKey, _proposal_from_doc
from varnir.config import network_config
from varnir.invoices import pay_invoice_approval_problem
from varnir.keys import on_wire_public_key
from varnir.tag_free_switch import clear_tag_free_switch_cache, read_tag_free_fees_on_from_nodes

VECTORS = json.loads((Path(__file__).parent / "vectors" / "pay-invoice-mb.json").read_text())
CTX = VECTORS["context"]


def test_every_vector_case_is_driven():
    assert {k: len(v) for k, v in VECTORS.items() if k != "context"} == {
        "approvals": 15,
        "switchReads": 17,
        "proposals": 8,
        "confirms": 14,
    }


@pytest.mark.parametrize("case", VECTORS["approvals"], ids=lambda c: c["name"])
def test_approvals(case):
    kw = {"tag_free_on": case["tagFreeOn"]} if "tagFreeOn" in case else {}
    got = pay_invoice_approval_problem(
        case["payerDoc"], case["key"], case["give"], tagged=case["tagged"], tenancy_invoice=case["tenancyInvoice"], **kw
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["switchReads"], ids=lambda c: c["name"])
def test_switch_reads(case, monkeypatch):
    asked = []

    def fake(url, *, body=None, timeout=0):
        asked.append(url)
        assert json.loads(body) == case["body"]
        reply = case["replies"].get(url[: -len("/a/stream")])
        if reply is None or reply == "down":
            raise urllib.error.URLError("ECONNREFUSED")
        if reply["status"] != 200:
            raise urllib.error.HTTPError(url, reply["status"], "error", {}, None)
        return reply["body"]

    monkeypatch.setattr("varnir.transport._request", fake)
    clear_tag_free_switch_cache()
    try:
        assert read_tag_free_fees_on_from_nodes(case["nodes"], case["cryptoTransferId"], fresh=True) is case["expected"]
    finally:
        clear_tag_free_switch_cache()
    assert sorted(asked) == case["asked"]


def test_switch_reads_are_cached_unless_fresh(monkeypatch):
    calls = []
    on = next(c for c in VECTORS["switchReads"] if c["name"] == "all-four-on")

    def fake(url, *, body=None, timeout=0):
        calls.append(url)
        return on["replies"][url[: -len("/a/stream")]]["body"]

    monkeypatch.setattr("varnir.transport._request", fake)
    clear_tag_free_switch_cache()
    try:
        assert read_tag_free_fees_on_from_nodes(on["nodes"], on["cryptoTransferId"]) is True
        assert read_tag_free_fees_on_from_nodes(on["nodes"], on["cryptoTransferId"]) is True
        assert len(calls) == 4, "the second read is the cached answer"
        assert read_tag_free_fees_on_from_nodes(on["nodes"], on["cryptoTransferId"], fresh=True) is True
        assert len(calls) == 8, "fresh asks the nodes again"
    finally:
        clear_tag_free_switch_cache()


@pytest.mark.parametrize("case", VECTORS["proposals"], ids=lambda c: c["name"])
def test_proposals(case):
    p = _proposal_from_doc(case["id"], case["doc"])
    assert {"entry": p.entry, "recipient": p.recipient, "invoice": p.invoice, "tenantFee": p.tenant_fee} == case["expected"]


def _confirm_client(case, monkeypatch, sent):
    client = VarnirClient(identity=CTX["identity"], private_key=CTX["privateKey"], config=network_config("testnet"))
    monkeypatch.setattr(
        client, "get_transfer_proposal", lambda pid: _proposal_from_doc(pid, json.loads(json.dumps(case["proposal"])))
    )
    key = LedgerKey(
        public_key=on_wire_public_key(CTX["publicKey"]), key_type="secp256k1", stake=100, label=None, umid=None,
        expire=None, scopes=[], policy=None,
    )
    monkeypatch.setattr(client, "list_ledger_keys", lambda: [key])
    streams = case["streams"]

    def read(ids, **_kw):
        def one(i):
            if streams.get(i) == "unreadable":
                return (None, "no quorum of nodes answered")
            if i not in streams:
                return (None, "not found on 2 agreeing nodes")
            return (json.loads(json.dumps(streams[i])), "")

        return {i: one(i) for i in ids}

    monkeypatch.setattr(client, "_read_agreed_streams", read)

    def submit(_nodes, body, **_kw):
        sent.append(json.loads(body))
        return {"$umid": "cd" * 32, "$summary": {"commit": 1}}

    monkeypatch.setattr("varnir.client.send_to_any_node", submit)
    return client


@pytest.mark.parametrize("case", VECTORS["confirms"], ids=lambda c: c["name"])
def test_confirms(case, monkeypatch):
    sent = []
    client = _confirm_client(case, monkeypatch, sent)
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(VarnirError) as e:
            client.confirm_transfer(case["proposalId"])
        assert (e.value.code.value, e.value.message) == (expected["error"]["code"], expected["error"]["message"])
        assert not sent, "nothing was signed"
        return
    client.confirm_transfer(case["proposalId"])
    assert len(sent) == 1
    tx = dict(sent[0]["$tx"])
    assert isinstance(tx.pop("$expire"), int)
    assert tx == expected["tx"]
    # Key order is the signed bytes' order: $o names the outputs in the reference's order.
    assert list(tx["$o"]) == list(expected["tx"]["$o"])
