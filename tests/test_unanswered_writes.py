"""``retryable`` when nobody answers.

A read is safe to call again. A submitted write is not: a node may have
committed it and lost the reply, and calling again signs a NEW transaction,
which can pay twice. The code stays ``NODE_UNREACHABLE`` either way. The calls
whose repeat the SDK makes safe itself (``onboard``, ``leave_tenant``,
``create_invoice`` with a retry token) stay retryable.
"""

import json
import urllib.error

import pytest

from varnir import OrderLeg, VarnirClient, VarnirError, VarnirErrorCode
from varnir.config import network_config

KEY = "0x" + "11" * 32
OTHER = "e" * 64
CONFIG = network_config("testnet", ledger_nodes=["http://n1.test", "http://n2.test"], gateways=["http://g.test"], contracts={"tenants": "d" * 64})


@pytest.fixture
def lost(monkeypatch):
    """Gateway reads answer an empty document; every POST is lost."""
    posts = []

    def request(url, *, body, timeout):
        if body is None:
            return '{"exists": false}' if "/exists" in url else "{}"
        if not url.endswith("/a/stream"):  # a node read is a POST too
            posts.append(url)
        raise urllib.error.URLError("connection reset")

    monkeypatch.setattr("varnir.transport._request", request)
    return posts


def client():
    return VarnirClient(identity="f" * 64, private_key=KEY, config=CONFIG)


def order():
    return client().create_order(
        give=OrderLeg(chain="sep", amount="1"), want=OrderLeg(chain="niles", amount="1"), expire_ms=9999999999999
    )


@pytest.mark.parametrize(
    "call, posts",
    [
        (lambda c: c.transfer_on_ledger(to_identity=OTHER, chain="sep", amount="1"), 2),
        (lambda c: c.send(chain="sep", to="0x" + "1" * 40, amount="1", settlement="l1"), 2),
        (lambda c: c.cancel_order(OTHER), 2),
        (lambda c: c.post_order(order()), 1),
    ],
    ids=["transfer_on_ledger", "send", "cancel_order", "post_order"],
)
def test_a_write_nobody_answered_is_not_retryable(lost, call, posts):
    with pytest.raises(VarnirError) as excinfo:
        call(client())
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    assert len(lost) == posts
    assert excinfo.value.retryable is False


def test_a_scanner_invoice_nobody_answered_is_not_retryable(monkeypatch):
    """Calling again would raise a second invoice."""

    def down(*_args, **_kw):
        raise urllib.error.URLError("connection reset")

    monkeypatch.setattr("urllib.request.urlopen", down)
    with pytest.raises(VarnirError) as excinfo:
        client().create_scanner_invoice(name="x", amount="1", wallet_ids=[OTHER])
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    assert excinfo.value.retryable is False
    with pytest.raises(VarnirError) as read:
        client().list_invoices()
    assert read.value.retryable is True


@pytest.mark.parametrize(
    "call",
    [lambda: VarnirClient.onboard(KEY, config=CONFIG), lambda: client().leave_tenant()],
    ids=["onboard", "leave_tenant"],
)
def test_a_write_the_sdk_makes_safe_to_repeat_stays_retryable(lost, call):
    with pytest.raises(VarnirError) as excinfo:
        call()
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    assert len(lost) == 2
    assert excinfo.value.retryable is True


@pytest.mark.parametrize("second", [None, "<html>maintenance</html>", "{}"], ids=["lost", "a page", "no status"])
@pytest.mark.parametrize(
    "refusal, cause",
    [
        ('{"status":"fail","error":"Malformed order"}', None),
        (
            '{"status":"fail","code":"plan_limit","limit":"openOrders","planId":"free","count":5,"cap":5}',
            VarnirErrorCode.PLAN_LIMIT,
        ),
        ('{"status":"fail","code":"APPROVAL_REQUIRED","error":"Order needs approval"}', VarnirErrorCode.TREASURY_GATED),
    ],
    ids=["refusal", "plan cap", "approval"],
)
def test_post_order_refused_by_one_gateway_and_lost_by_another_is_unknown(monkeypatch, refusal, cause, second):
    """The gateway that did not answer may have booked the order."""
    signed = order()

    def request(url, *, body, timeout):
        if url.startswith("http://g1.test"):
            return refusal
        if second is not None:
            return second
        raise urllib.error.URLError("connection reset")

    monkeypatch.setattr("varnir.transport._request", request)
    config = network_config("testnet", ledger_nodes=["http://n1.test"], gateways=["http://g1.test", "http://g2.test"])
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity="f" * 64, private_key=KEY, config=config).post_order(signed)
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    assert excinfo.value.retryable is False
    assert "may be resting" in excinfo.value.message
    # The plan cap and the approval gate stay visible, without deciding the outcome.
    assert getattr(excinfo.value.__cause__, "code", None) == cause
    if cause is VarnirErrorCode.PLAN_LIMIT:
        assert excinfo.value.__cause__.plan_limit["cap"] == 5


def test_place_order_gated_by_one_gateway_and_lost_by_another_proposes_that_order(monkeypatch):
    """The proposal names the same order; a refused one leaves the outcome unknown."""

    def place(ledger):
        sigs, proposed = [], []

        def request(url, *, body, timeout):
            if body and b"$tx" in body:
                proposed.append(json.loads(body)["$tx"])
                return json.dumps(ledger)
            if url.endswith("/order"):
                sigs.append(json.loads(body)["sig"])
                if url.startswith("http://g1.test"):
                    return '{"status":"fail","code":"APPROVAL_REQUIRED","error":"Order needs approval"}'
                raise urllib.error.URLError("connection reset")
            return "{}"

        monkeypatch.setattr("varnir.transport._request", request)
        config = network_config(
            "testnet", ledger_nodes=["http://n1.test"], gateways=["http://g1.test", "http://g2.test"]
        )
        c = VarnirClient(identity="f" * 64, private_key=KEY, config=config)
        monkeypatch.setattr(c, "_order_needs_approval_for", lambda give: False)
        try:
            leg = OrderLeg(chain="sep", amount="1")
            return c.place_order(give=leg, want=leg, expire_ms=4_070_908_800_000), sigs, proposed
        except VarnirError as error:
            return error, sigs, proposed

    placed, sigs, proposed = place({"$umid": "u", "$summary": {"commit": 1}, "$responses": [{"proposal": "p" * 64}]})
    assert getattr(placed, "status", None) == "awaiting_approval", placed
    assert [(tx["$entry"], tx["$i"]["maker"]["sig"]) for tx in proposed] == [("proposeOrder", sigs[0])]
    refused, _, _ = place({"$umid": "u", "$summary": {"commit": 0, "errors": ["Order already filled or cancelled"]}})
    assert refused.code is VarnirErrorCode.NODE_UNREACHABLE and "may be resting" in refused.message
