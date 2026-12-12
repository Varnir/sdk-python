"""Cross-language conformance for invoices on the ledger.

``tests/vectors/invoices.json`` is generated FROM ``@varnir/chain-client``
(the TypeScript SDK's ``src/invoices.ts``) by ``tests/vectors/generate-invoices.ts``
(run instructions in its header). The other language ports copy it and check
the same cases.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.invoices import (
    invoice_cancel_tx,
    invoice_create_tx,
    invoice_id_of,
    invoice_index_key,
    next_free_invoice_amount,
    parse_invoice_amount_taken,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "invoices.json").read_text())


def test_every_vector_case_is_driven():
    """Exact guards: a regenerated file with fewer or more cases fails here."""
    assert {k: len(v) for k, v in VECTORS.items()} == {
        "ids": 3,
        "indexKeys": 11,
        "nextFree": 16,
        "creates": 3,
        "cancels": 1,
        "refusals": 8,
    }


@pytest.mark.parametrize("case", VECTORS["ids"], ids=lambda c: c["umid"][:12])
def test_invoice_id(case):
    assert invoice_id_of(case["umid"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["indexKeys"], ids=lambda c: c["name"])
def test_index_key(case):
    assert invoice_index_key(case["network"], case.get("token"), case["amount"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["nextFree"], ids=lambda c: c["name"])
def test_next_free_amount(case):
    got = next_free_invoice_amount(
        case["wallet"], case["network"], case.get("token"), case["amount"], case["now"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["creates"], ids=lambda c: c["name"])
def test_create_tx(case):
    i = case["input"]
    tx = invoice_create_tx(
        contract=i["contract"],
        creator=i["creator"],
        wallet=i["wallet"],
        network=i["network"],
        token=i["token"],
        amount=i["amount"],
        expires=i["expires"],
        namespace=i["namespace"],
        fixed_expire_at=case["expireAt"],
    )
    assert tx == case["expected"]
    # The key order IS the signed bytes: pinned against the reference's own serialisation.
    assert json.dumps(tx, separators=(",", ":")) == case["json"]


@pytest.mark.parametrize("case", VECTORS["cancels"], ids=lambda c: c["name"])
def test_cancel_tx(case):
    i = case["input"]
    tx = invoice_cancel_tx(
        contract=i["contract"],
        creator=i["creator"],
        invoice=i["invoice"],
        wallet=i["wallet"],
        namespace=i["namespace"],
        fixed_expire_at=case["expireAt"],
    )
    assert tx == case["expected"]
    assert json.dumps(tx, separators=(",", ":")) == case["json"]


@pytest.mark.parametrize("case", VECTORS["refusals"], ids=lambda c: c["message"][:40] or "empty")
def test_amount_taken_refusal(case):
    assert parse_invoice_amount_taken(case["message"]) == case["expected"]


def test_open_invoices_of_keeps_a_reserved_entry_past_its_expiry_and_names_the_hold():
    from varnir.invoices import open_invoices_of

    hold = "d" * 64
    k = lambda a: invoice_index_key("TRX-NILE", "#native", a)  # noqa: E731
    w = {
        "openInvoices": {
            k("100"): {"invoiceId": "a", "expires": 2000, "reserved": hold},
            k("101"): {"invoiceId": "b", "expires": 2000},
            k("102"): {"invoiceId": "c", "expires": 5000},
        }
    }
    assert open_invoices_of(w, 3000) == [
        {"key": k("100"), "invoiceId": "a", "expires": 2000, "reserved": hold},
        {"key": k("102"), "invoiceId": "c", "expires": 5000},
    ]
    assert [(e["invoiceId"], e.get("reserved")) for e in open_invoices_of(w, 1000)] == [
        ("a", hold),
        ("b", None),
        ("c", None),
    ]
