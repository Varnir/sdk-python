"""Cross-language conformance for the ledger-invoice follow-ups.

``tests/vectors/invoices-followups.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-invoices-followups.ts`` (run instructions and what each group
means in its header): the entry umids of a "Transaction Exists" lookup, the fee terms a
member-signed tenancy invoice snapshots, the member-signed ``create`` and the deposit
minimum ``create_invoice`` checks before anything is signed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from activeledger import canonical_json

from varnir.deposit_minimum import ledger_invoice_minimum_problem
from varnir.invoices import entry_umid_candidates, invoice_create_tx, invoice_terms_for
from varnir.networks import chain_config

VECTORS = json.loads((Path(__file__).parent / "vectors" / "invoices-followups.json").read_text())


def test_every_vector_case_is_driven():
    """Exact guards: a regenerated file with fewer or more cases fails here."""
    assert {k: len(v) for k, v in VECTORS.items()} == {
        "entryUmids": 2,
        "invoiceTerms": 9,
        "tenancyCreates": 2,
        "depositMinimums": 22,
    }


@pytest.mark.parametrize("case", VECTORS["entryUmids"], ids=lambda c: c["name"])
def test_entry_umids(case):
    # This SDK's own serialisation of the entry is the bytes the vector pins.
    assert canonical_json(case["entry"]) == case["json"]
    assert entry_umid_candidates(case["entry"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["invoiceTerms"], ids=lambda c: c["name"])
def test_invoice_terms(case):
    if "error" in case:
        with pytest.raises(ValueError) as e:
            invoice_terms_for(case["master"], case["version"], case["network"], case["token"])
        assert str(e.value) == case["error"]
    else:
        got = invoice_terms_for(case["master"], case["version"], case["network"], case["token"])
        assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["tenancyCreates"], ids=lambda c: c["name"])
def test_tenancy_create(case):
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
        tenant=i["tenant"],
    )
    tx["$r"] = {"tenant": i["tenant"]["id"]}  # appended as create_invoice does
    assert tx == case["expected"]
    assert canonical_json(tx) == case["json"], "key order is the signed bytes"


@pytest.mark.parametrize("case", VECTORS["depositMinimums"], ids=lambda c: c["name"])
def test_deposit_minimum(case):
    got = ledger_invoice_minimum_problem(
        case["ledgerCode"], case["label"], case["token"], case["symbol"], case["decimals"], case["amountRaw"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize(
    "case",
    [c for c in VECTORS["depositMinimums"] if not c["chain"].startswith("btc")],
    ids=lambda c: c["name"],
)
def test_deposit_minimum_chain_facts_match_this_sdks_chain_table(case):
    cfg = chain_config(case["chain"])
    assert (cfg.ledger_code, cfg.label) == (case["ledgerCode"], case["label"])
    if case["token"] == "#native":
        assert (cfg.native_symbol, cfg.native_decimals) == (case["symbol"], case["decimals"])
