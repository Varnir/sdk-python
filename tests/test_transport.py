"""The commit-vs-errors decision, which is the double-send trap.

These three response shapes are measured, not invented - they are the ones
recorded in ``send-to-any-node.ts`` from a live four-node network. The middle
case is the whole point: a transaction that COMMITTED while one node reported
an error. Reading that as a failure tells a caller no money moved when it did,
and the natural response - retry - moves it a second time.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from varnir import VarnirErrorCode
from varnir.errors import VarnirError
from varnir.transport import LedgerRejection, send_to_any_node

# Measured shapes, from the reference implementation's own doc comment.
CLEAN_SUCCESS: Dict[str, Any] = {
    "$umid": "abc",
    "$summary": {"total": 3, "vote": 3, "commit": 1},
    "$streams": {"new": [{"id": "s1"}]},
}
GENUINE_REJECTION: Dict[str, Any] = {
    "$summary": {"total": 4, "vote": 0, "commit": 0, "errors": ["Part-Balance to low : 0"]},
    "$streams": {},
}
COMMITTED_ANYWAY: Dict[str, Any] = {
    "$umid": "def",
    "$summary": {
        "total": 4,
        "vote": 3,
        "commit": 1,
        "errors": ["Input Stream Position Incorrect"],
    },
    "$streams": {"new": [{"id": "s2"}]},
}


@pytest.fixture
def fake_node(monkeypatch):
    """Replace the one HTTP call with a canned body."""

    def _install(body: Any) -> None:
        monkeypatch.setattr(
            "varnir.transport._request", lambda *args, **kwargs: json.dumps(body)
        )

    return _install


def test_clean_success_returns_the_response(fake_node):
    fake_node(CLEAN_SUCCESS)
    out = send_to_any_node(["https://node1.example"], "{}")
    assert out["$umid"] == "abc"


def test_genuine_rejection_raises_with_a_classified_code(fake_node):
    fake_node(GENUINE_REJECTION)
    with pytest.raises(LedgerRejection) as excinfo:
        send_to_any_node(["https://node1.example"], "{}")
    # Not merely "it raised" - the code is what a caller branches on.
    assert excinfo.value.code is VarnirErrorCode.INSUFFICIENT_BALANCE


def test_committed_with_an_error_is_a_SUCCESS(fake_node):
    """The double-send trap.

    If this ever raises, the SDK is telling callers a committed payment failed,
    and a retrying caller will send it twice. That has been observed live -
    same amount and destination, 0.7s apart.
    """
    fake_node(COMMITTED_ANYWAY)
    out = send_to_any_node(["https://node1.example"], "{}")
    assert out["$umid"] == "def"
    # The error is left in place: it is a signal about node health, not about
    # whether the transaction happened.
    assert out["$summary"]["errors"] == ["Input Stream Position Incorrect"]


def test_neither_committed_nor_errored_refuses_to_guess(fake_node):
    fake_node({"$summary": {"total": 4, "vote": 0, "commit": 0}})
    with pytest.raises(VarnirError) as excinfo:
        send_to_any_node(["https://node1.example"], "{}")
    assert excinfo.value.code is VarnirErrorCode.CONTRACT_REJECTED


@pytest.mark.parametrize("body", [[], ["x"], "ok", 1, None, {"$summary": ["x"]}])
def test_a_non_object_reply_is_a_typed_error_not_an_attribute_error(fake_node, monkeypatch, body):
    """Valid JSON that isn't an object must raise the SDK's own error, once."""
    calls = []
    monkeypatch.setattr(
        "varnir.transport._request",
        lambda *args, **kwargs: calls.append(1) or json.dumps(body),
    )
    with pytest.raises(VarnirError) as excinfo:
        send_to_any_node(["https://node1.example", "https://node2.example"], "{}")
    assert excinfo.value.code is VarnirErrorCode.CONTRACT_REJECTED
    # An answer, not a transport failure: the bytes go to no second node.
    assert len(calls) == 1


def test_no_hosts_is_node_unreachable():
    with pytest.raises(VarnirError) as excinfo:
        send_to_any_node([], "{}")
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    # The one code that is safe to retry blindly.
    assert excinfo.value.retryable is True


def test_every_request_names_itself_not_python_urllib(monkeypatch):
    """The testnet edge answers 403 to urllib's default User-Agent, so each request must send its own."""
    import urllib.request

    seen = []

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"{}"

    def fake_urlopen(req, timeout=None):
        seen.append(req)
        return _Response()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    from varnir import transport

    transport._request("http://example.test/a", body=None, timeout=1)
    transport._request("http://example.test/b", body=b"{}", timeout=1)
    for req in seen:
        agent = req.get_header("User-agent")
        assert agent and agent.startswith("varnir-python/"), agent
    assert seen[1].get_header("Content-type") == "application/json"
