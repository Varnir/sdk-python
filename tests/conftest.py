"""Shared test setup.

The advisory reserved/available guard (``send``, ``transfer_on_ledger``,
``create_order``, ``build_swap``) reads the public order book from the gateways
before it signs. A unit test that fakes the ledger but not that read would
otherwise go to the real testnet gateways, so by default the book read fails the
way a dead gateway does and the guard steps aside (it is best-effort by design).

A test module that fakes the transport itself - ``urllib.request.urlopen``, as
``test_request_vectors.py`` does - sets ``TRANSPORT_FAKED = True`` at module
level and gets the real read path.
"""

from __future__ import annotations

import pytest

from varnir.errors import VarnirError, VarnirErrorCode


@pytest.fixture(autouse=True)
def _no_live_order_book(request, monkeypatch):
    if getattr(request.module, "TRANSPORT_FAKED", False):
        return
    from varnir import _orders

    real = _orders.gateway_get

    def offline(gateways, path, **kwargs):
        if path in ("/book/orders", "/orders"):
            raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, f"offline test: {path} not faked")
        return real(gateways, path, **kwargs)

    monkeypatch.setattr(_orders, "gateway_get", offline)


# Modules that drive node reads through real local sockets (the tracked connection is what they test).
_REAL_NODE_READ_MODULES = {
    "test_node_read_hardening",
    "test_node_read_round3",
    "test_node_read_amplification",
    "test_transport",
}


@pytest.fixture(autouse=True)
def node_reads_through_urlopen(request, monkeypatch):
    """Tag-free tenancy fees (plan B7): an on-ledger transfer with no tenant first reads this identity's own stream
    from the ledger nodes (``POST /a/stream``). Node reads normally go through their own tracked connection
    (``transport.Exchange``), which no ``urlopen`` fake sees; this routes them through ``urllib.request.urlopen`` (looked
    up at call time) so a module's request recorder answers and records them, and no test reaches a real node. Autouse: a
    module that patches ``transport._request`` itself overrides it."""
    if request.module.__name__.rsplit(".", 1)[-1] in _REAL_NODE_READ_MODULES:
        return
    import urllib.request

    from varnir import transport

    def through_urlopen(url, *, body, timeout):
        headers = {"user-agent": transport.USER_AGENT, "accept": "application/json"}
        if body is not None:
            headers["content-type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.read().decode("utf-8")

    monkeypatch.setattr(transport, "_request", through_urlopen)
