"""Cross-language conformance for paying a ledger invoice from a balance.

``tests/vectors/pay-invoice.json`` is generated FROM ``@varnir/chain-client`` (see
``tests/vectors/README-pay-invoice.md``). Exact counts: 3 builds, 41 checks.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.invoices import pay_invoice_doc_problem, pay_invoice_funds_problem, pay_invoice_tx

VECTORS = json.loads((Path(__file__).parent / "vectors" / "pay-invoice.json").read_text())


def test_every_vector_case_is_driven():
    assert {k: len(v) for k, v in VECTORS.items()} == {"builds": 3, "checks": 41}


@pytest.mark.parametrize("case", VECTORS["builds"], ids=lambda c: c["name"])
def test_pay_invoice_tx(case):
    i = case["input"]
    tx = pay_invoice_tx(
        contract=i["contract"],
        payer=i["payer"],
        invoice=i["invoice"],
        wallet=i["wallet"],
        creator=i["creator"],
        network=i["network"],
        token=i["token"],
        amount=i["amount"],
        namespace=i["namespace"],
        fixed_expire_at=case["expireAt"],
    )
    assert tx == case["expected"]
    # The key order IS the signed bytes.
    assert json.dumps(tx, separators=(",", ":"), ensure_ascii=False) == case["json"]


def _refusal(case):
    """The two stages the README names: checks 1-7, then 8-10 (the wallet read only follows a pass)."""
    problem = pay_invoice_doc_problem(case["invoiceId"], case["payer"], case["invoice"], case["now"])
    if "error" in problem:
        return problem["error"], None
    fields = problem["fields"]
    funds = pay_invoice_funds_problem(case["invoiceId"], fields, case["wallet"], case["payerDoc"])
    return funds, {k: fields[k] for k in ("wallet", "creator", "network", "token", "amount")}


@pytest.mark.parametrize("case", VECTORS["checks"], ids=lambda c: c["name"])
def test_pay_invoice_checks(case):
    refusal, fields = _refusal(case)
    assert refusal == case["expected"]
    if case["expectedFields"] is None:
        # A refusal in checks 1-7 names no fields; checks 8-10 do, and the vector says so.
        problem = pay_invoice_doc_problem(case["invoiceId"], case["payer"], case["invoice"], case["now"])
        assert "error" in problem
    else:
        assert fields == case["expectedFields"]
