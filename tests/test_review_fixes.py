"""Regression tests for the review of the Python parity PR."""

from __future__ import annotations

from typing import List

import pytest

from varnir import HoldRejectedError, VarnirClient

from test_parity_behaviour import LEG, World
from test_wallet_check import ADDRESS, FAST, Api, _client, _quote, _ref, _tron_fetch

TRANSPORT_FAKED = True


def test_wait_for_transfer_still_takes_umid_as_a_keyword(monkeypatch):
    w = World(monkeypatch)
    w.routes["/receipt/u9"] = {"success": True, "umid": "u9"}
    assert w.client.wait_for_transfer(umid="u9", interval_seconds=0)["umid"] == "u9"
    with pytest.raises(TypeError):
        w.client.wait_for_transfer()


def test_post_order_tries_every_gateway_when_one_raises_something_unexpected(monkeypatch):
    from varnir import _orders

    w = World(monkeypatch)
    signed = w.client.create_order(give=LEG, want=LEG, expire_ms=4_070_908_800_000)
    asked: List[str] = []

    def post(gateways, path, payload, **kw):
        asked.append(gateways[0])
        if len(asked) == 1:
            raise ValueError("reply longer than the 8 MB cap")
        return {"status": "ok"}

    monkeypatch.setattr(_orders, "gateway_post", post)
    w.client.post_order(signed)  # one gateway accepting is enough
    assert len(asked) == len(w.client.config.gateways)


def test_the_hold_missing_loop_counts_the_pass_that_placed_the_hold(monkeypatch):
    """The reference's `for (attempt = 0; ; attempt++)` counts every pass: a retry
    with a ref posts, places the hold, then waits 2x and 3x (not 1x, 2x, 3x) and
    makes four POSTs in all."""
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (409, {"error": "hold_missing"}))
    client = _client(monkeypatch, api)
    waits: List[float] = []
    monkeypatch.setattr(VarnirClient, "_wallet_check_retry_delay", 1.0)
    real_context = VarnirClient._wallet_check_context

    def context(self, method):
        ctx = real_context(self, method)
        ctx.sleep = waits.append
        return ctx

    monkeypatch.setattr(VarnirClient, "_wallet_check_context", context)
    with pytest.raises(HoldRejectedError):
        client.check_wallet(ADDRESS, ref=_ref("bs00"), fetch=_tron_fetch(), fetch_options=FAST)
    posts = [e for e in api.log if e[0] == "POST" and "$tx" not in (e[2] or "")]
    assert len(posts) == 4 and len(api.holds) == 1
    assert [x for x in waits if x in (1.0, 2.0, 3.0)] == [2.0, 3.0]
