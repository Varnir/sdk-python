"""The write path, mocked at the transport boundary.

The case these exist for is the one that reads as success and is not: a send
over the co-sign threshold returns a HELD proposal, with a umid and no
exception. Code that treats "did not throw" as "money moved" reports a payment
that has not happened - a bug this project shipped once already.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from varnir import VarnirErrorCode
from varnir.client import VarnirClient
from varnir.errors import VarnirError
from varnir.keys import compute_identity
from varnir.signing import public_key_for_private_key
from varnir.transport import LedgerRejection

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

SETTLED_RESPONSE: Dict[str, Any] = {
    "$umid": "umid-settled",
    "$summary": {"vote": 3, "commit": 1},
    "$streams": {"new": [{"id": "ordinary-stream"}]},
}
HELD_RESPONSE: Dict[str, Any] = {
    "$umid": "umid-held",
    "$summary": {"vote": 3, "commit": 1},
    "$streams": {"new": [{"id": "proposal-stream"}]},
}
PROPOSAL_DOC: Dict[str, Any] = {
    "requiresTreasury": True,
    "umid": "umid-held",
    "request": {"network": "TRX-NILE", "token": "#native", "amount": "2000000"},
    "expiresAt": "2099-01-01T00:00:00Z",
}


@pytest.fixture
def client(monkeypatch):
    def _submit(_nodes, _body, **_kw):
        return _submit.response

    _submit.response = SETTLED_RESPONSE

    def _get(_gateways, path, **_kw):
        if "proposal-stream" in path:
            return PROPOSAL_DOC
        # An ordinary stream created by a normal send is NOT a proposal.
        return {"requiresTreasury": False}

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
    monkeypatch.setattr("varnir.client.gateway_get", _get)
    c = VarnirClient(identity=ID, private_key=KEY)
    c._test_submit = _submit  # type: ignore[attr-defined]
    return c


def test_a_straight_through_send_is_settled(client):
    result = client.send(chain="niles", amount="1", to="TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH")
    assert result.settled is True
    assert result.held is False
    assert result.umid == "umid-settled"
    assert result.proposal is None


def test_an_over_threshold_send_is_HELD_not_settled(client):
    """The trap: a umid, no exception, and no money moved."""
    client._test_submit.response = HELD_RESPONSE
    result = client.send(chain="niles", amount="2", to="TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH")
    assert result.held is True
    assert result.settled is False
    assert result.proposal is not None
    assert result.proposal.request["amount"] == "2000000"
    # It still returns a umid, which is exactly why `settled` has to be checked
    # rather than the mere absence of an exception.
    assert result.umid == "umid-held"


def test_transfer_on_ledger_has_the_same_hold_semantics(client):
    client._test_submit.response = HELD_RESPONSE
    result = client.transfer_on_ledger(
        chain="niles", amount="2", to_identity="deadbeef"
    )
    assert result.held is True


def test_a_proposal_with_no_expiry_reads_as_expired(monkeypatch):
    """Fail CLOSED - the opposite of a ledger key, deliberately."""
    undated = dict(PROPOSAL_DOC)
    undated.pop("expiresAt")
    monkeypatch.setattr("varnir.client.gateway_get", lambda *a, **k: undated)
    proposal = VarnirClient(identity=ID).get_transfer_proposal("proposal-stream")
    assert proposal is not None
    assert proposal.is_expired is True


def test_an_ordinary_stream_is_not_mistaken_for_a_proposal(monkeypatch):
    """The normal send path creates streams too - requiresTreasury is the test."""
    monkeypatch.setattr(
        "varnir.client.gateway_get", lambda *a, **k: {"requiresTreasury": False}
    )
    assert VarnirClient(identity=ID).get_transfer_proposal("x") is None


def test_a_volatile_stream_is_never_even_requested():
    """A bug that fed one of these into a read would put a key share on the wire."""
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=ID).get_transfer_proposal("abc:volatile")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION


def test_add_key_refuses_a_zone_less_expiry(client):
    """A zone-less instant is a consensus split, not a formatting nit."""
    with pytest.raises(VarnirError) as excinfo:
        client.add_key(public_key="0xabc", expire="2027-01-01T00:00:00")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "timezone" in str(excinfo.value)


def test_add_key_accepts_a_zoned_expiry(client):
    client.add_key(public_key="0xabc", expire="2027-01-01T00:00:00Z")
    client.add_key(public_key="0xabc", expire="2027-01-01T00:00:00+01:00")


def test_a_read_client_refuses_to_write():
    """A client with no key holds no key material, and says so clearly."""
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=ID).send(chain="niles", amount="1")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "private key" in str(excinfo.value)


def test_onboard_targets_a_custom_network_via_config_override(monkeypatch):
    """`onboard` must be able to reach a deployment that isn't a named network -
    Varnir's local development network, or a private testnet with its own contract ids/gateways -
    the same override the constructor itself accepts (matching the TS
    reference's `resolveNetwork(network, endpoints)`)."""
    from varnir.config import network_config

    custom = network_config(
        "testnet",
        gateways=["https://custom-gateway.local"],
        ledger_nodes=["https://custom-node.local"],
    )

    seen_gateways = []

    def _get(gateways, _path, **_kwargs):
        seen_gateways.append(list(gateways))
        # Short-circuits onboard: the identity already exists, so nothing is
        # submitted and the private-key-derived identity is trusted directly.
        return {"exists": True}

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    client = VarnirClient.onboard(KEY, config=custom)

    assert client.config is custom
    assert seen_gateways
    assert seen_gateways[0] == ["https://custom-gateway.local"]


@pytest.mark.parametrize(
    "errors",
    [
        ["Deterministic Stream Name Exists"],
        [
            "Deterministic Stream Name Exists",
            f"Result not confirmed, check {'c' * 64} before sending this transaction again",
        ],
    ],
)
def test_onboard_answers_with_the_keys_own_id_when_the_name_exists(monkeypatch, errors):
    monkeypatch.setattr("varnir.client.gateway_get", lambda *_a, **_k: {"exists": False})
    monkeypatch.setattr(
        "varnir.transport._request",
        lambda *_a, **_k: json.dumps({"$summary": {"commit": 0, "errors": errors}}),
    )
    assert VarnirClient.onboard(KEY).identity == compute_identity(public_key_for_private_key(KEY))


def test_onboard_raises_when_the_outcome_is_unknown(monkeypatch):
    monkeypatch.setattr("varnir.client.gateway_get", lambda *_a, **_k: {"exists": False})
    monkeypatch.setattr(
        "varnir.transport._request", lambda *_a, **_k: json.dumps({"error": "Request Failed"})
    )
    with pytest.raises(LedgerRejection) as excinfo:
        VarnirClient.onboard(KEY)
    assert excinfo.value.after_transport_failure
