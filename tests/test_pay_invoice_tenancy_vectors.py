"""Cross-language conformance for paying a TENANCY invoice, or paying as a tenancy member.

``tests/vectors/pay-invoice-tenancy.json`` is generated FROM ``@varnir/chain-client`` (see
``tests/vectors/README-pay-invoice.md``). Exact counts: builds 5, docChecks 9, funds 4, payerTenancy 20,
memberHere 5, approvals 18, creatorShard 8, unpriceable 12. ``pay-invoice.json`` (3 builds, 41 checks)
is still pinned by ``test_pay_invoice_vectors.py``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.invoice_tenancy import invoice_creator_shard, invoice_unpriceable
from varnir.invoices import (
    build_member_pay_invoice,
    pay_invoice_approval_problem,
    pay_invoice_doc_problem,
    pay_invoice_funds_problem,
    pay_invoice_member_here_problem,
    pay_invoice_payer_tenancy,
    pay_invoice_tx,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "pay-invoice-tenancy.json").read_text())


def _compact(tx):
    return json.dumps(tx, separators=(",", ":"), ensure_ascii=False)


def test_every_vector_case_is_driven():
    assert {k: len(v) for k, v in VECTORS.items()} == {
        "builds": 5,
        "docChecks": 9,
        "funds": 4,
        "payerTenancy": 20,
        "memberHere": 5,
        "approvals": 18,
        "creatorShard": 8,
        "unpriceable": 12,
    }


@pytest.mark.parametrize("case", VECTORS["builds"], ids=lambda c: c["name"])
def test_builds(case):
    i = case["input"]
    common = dict(
        contract=i["contract"], payer=i["payer"], invoice=i["invoice"], wallet=i["wallet"],
        creator=i["creator"], network=i["network"], token=i["token"], amount=i["amount"],
        namespace=i["namespace"], invoice_tenant=i.get("invoiceTenant"),
    )
    if "tenantId" not in i:
        tx = pay_invoice_tx(**common, fixed_expire_at=case["expireAt"])
    else:
        built = build_member_pay_invoice(
            **common, tenant_id=i["tenantId"], master=i["master"], parent=i.get("parent"),
            payer_state=i["payerState"], expire_at=case["expireAt"], now=case["now"],
        )
        tx = built["tx"]
        assert built["quote"]["fee"] == case["payerFee"]
        assert built["shardId"] == case["payerShard"]
        assert built["entryLabel"] == case["entryLabel"]
    assert tx == case["expected"]
    # The key order IS the signed bytes.
    assert _compact(tx) == case["json"]


@pytest.mark.parametrize("case", VECTORS["docChecks"], ids=lambda c: c["name"])
def test_doc_checks(case):
    problem = pay_invoice_doc_problem(case["invoiceId"], case["payer"], case["invoice"], case["now"], tenancy=True)
    if case["expected"] is not None:
        assert problem == {"error": case["expected"]}
        assert case["expectedFields"] is None
    else:
        assert problem == {"fields": {**case["expectedFields"], "key": case["invoice"].get("key")}}


@pytest.mark.parametrize("case", VECTORS["docChecks"], ids=lambda c: c["name"])
def test_without_the_tenancy_option_a_tenancy_invoice_is_still_refused(case):
    problem = pay_invoice_doc_problem(case["invoiceId"], case["payer"], case["invoice"], case["now"])
    if case["expected"] is None and case["expectedFields"]["kind"] != "hub":
        assert problem["error"]["code"] == "VALIDATION" and "tenancy" in problem["error"]["message"]


@pytest.mark.parametrize("case", VECTORS["funds"], ids=lambda c: c["name"])
def test_funds(case):
    got = pay_invoice_funds_problem(case["invoiceId"], case["fields"], case["wallet"], case["payerDoc"], case["payerFee"])
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["payerTenancy"], ids=lambda c: c["name"])
def test_payer_tenancy(case):
    args = [case["invoice"], case["payer"], case["payerDoc"], case["at"], case["named"]]
    if "recordMaster" in case:
        args.append(case["recordMaster"])
    assert pay_invoice_payer_tenancy(*args) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["memberHere"], ids=lambda c: c["name"])
def test_member_here(case):
    assert pay_invoice_member_here_problem(case["payerDoc"], case["at"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["approvals"], ids=lambda c: c["name"])
def test_approvals(case):
    got = pay_invoice_approval_problem(
        case["payerDoc"], case["key"], case["give"], tagged=case["tagged"], tenancy_invoice=case["tenancyInvoice"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["creatorShard"], ids=lambda c: c["name"])
def test_creator_shard(case):
    streams = case["streams"]
    expected = case["expected"]
    try:
        shard_id, _state = invoice_creator_shard(case["tenantId"], case["creator"], lambda i: streams.get(i))
    except ValueError as error:
        assert {"error": str(error)} == expected
    else:
        assert {"id": shard_id} == expected


@pytest.mark.parametrize("case", VECTORS["unpriceable"], ids=lambda c: c["name"])
def test_unpriceable(case):
    assert invoice_unpriceable(case["state"], case["tenantId"], case["now"]) == case["expected"]


@pytest.mark.parametrize("where", ["restriction", "key"])
def test_an_empty_policy_object_is_still_a_policy_for_a_tagged_payment(where):
    # The reference reads `(entry && entry.policy) || key.policy`, then `if (tagged && policy)`: {} is truthy in JS.
    key = {"hash": "h1", "stake": 100, "policy": {} if where == "key" else None}
    payer_doc = {"restrictions": {"h1": {"policy": {}}}} if where == "restriction" else {}
    got = pay_invoice_approval_problem(payer_doc, key, {"network": "n", "token": "t", "amount": "1"}, tagged=True, tenancy_invoice=False)
    assert got["code"] == "VALIDATION" and "a key with a spending policy cannot send a payment tagged" in got["message"]
