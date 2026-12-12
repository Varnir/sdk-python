"""The read client, against canned stream documents.

No network: each test installs a stream doc and checks what the client makes of
it. The shapes are the ones the gateway actually returns.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from varnir.client import NATIVE_TOKEN_KEY, VarnirClient
from varnir.errors import VarnirError, VarnirErrorCode

IDENTITY = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
REGISTRY = "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0"

STREAM: Dict[str, Any] = {
    "layer2": {
        "TRX-NILE": {"#native": {"balance": "21531000"}},
        "SEP": {"#native": {"balance": "1000000000000000000"}},
    },
    "restrictions": {
        "h2": {"version": 1, "scopes": ["invoices:create"], "policy": {"version": 1}},
    },
}

#: The identity's META document (`/console/stream/<id>:stream`) - a SEPARATE
#: gateway read from STREAM above. Authorities live here, not on the plain
#: stream; joining the wrong document is exactly the bug this pins.
META: Dict[str, Any] = {
    "authorities": [
        {"public": "OWNERKEY", "type": "falcon-512", "stake": 100, "label": "owner", "hash": "h1"},
        {
            "public": "AGENTKEY",
            "type": "falcon-512",
            "stake": 0,
            "label": "proposer",
            "hash": "h2",
            "expire": "2099-01-01T00:00:00Z",
        },
        {
            "public": "LAPSEDKEY",
            "type": "falcon-512",
            "stake": 0,
            "label": "proposer",
            "hash": "h3",
            "expire": "2020-01-01T00:00:00Z",
        },
    ]
}

REGISTRY_DOC: Dict[str, Any] = {
    "tokens": {
        "TRX-NILE": {
            "9b28202c90af764ffa36279857a6d7cd928bb06c": {"symbol": "USDT", "decimals": 6}
        }
    }
}


@pytest.fixture
def client(monkeypatch):
    def _get(_gateways, path, **_kwargs):
        if REGISTRY in path:
            return REGISTRY_DOC
        if path.endswith(("%3Astream", ":stream")):
            return META
        return STREAM

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    return VarnirClient(identity=IDENTITY)


def test_balances_render_native_at_the_chains_own_decimals(client):
    by_network = {b.network: b for b in client.get_balances()}
    # 6dp and 18dp in one call - the case a single global scale cannot express.
    assert by_network["TRX-NILE"].amount == "21.531"
    assert by_network["SEP"].amount == "1"
    assert by_network["TRX-NILE"].is_native


def test_raw_is_always_present_and_exact(client):
    raws = {b.network: b.raw for b in client.get_balances()}
    assert raws["TRX-NILE"] == "21531000"
    assert raws["SEP"] == "1000000000000000000"


def test_unknown_decimals_leave_amount_none_rather_than_guessing(monkeypatch):
    """A guessed scale displays a balance wrong by orders of magnitude."""
    stream = {"layer2": {"TRX-NILE": {"0xdeadbeef": {"balance": "12345"}}}}

    def _get(_gateways, path, **_kwargs):
        return {"tokens": {}} if REGISTRY in path else stream

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    balance = VarnirClient(identity=IDENTITY).get_balances()[0]
    assert balance.raw == "12345"
    assert balance.amount is None
    assert balance.decimals is None


def test_a_registry_failure_does_not_fail_the_balances(monkeypatch):
    from varnir.errors import VarnirError, VarnirErrorCode

    def _get(_gateways, path, **_kwargs):
        if REGISTRY in path:
            raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "gateways down")
        return STREAM

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    balances = VarnirClient(identity=IDENTITY).get_balances()
    # Native still renders: its decimals come from the chain table, not the
    # registry. The raw amounts are exact regardless.
    assert {b.network for b in balances} == {"TRX-NILE", "SEP"}
    assert all(b.raw for b in balances)


def test_keys_expose_scopes_policy_and_expiry(client):
    keys = {k.public_key: k for k in client.list_ledger_keys()}
    assert keys["OWNERKEY"].is_owner
    assert keys["AGENTKEY"].scopes == ["invoices:create"]
    assert keys["AGENTKEY"].policy == {"version": 1}
    assert keys["AGENTKEY"].expire == "2099-01-01T00:00:00Z"


def test_a_key_with_no_expire_never_expires(client):
    """Fail OPEN, matching the engine - and the opposite of a proposal.

    Almost every authority on every network predates the field. Failing closed
    here would report every identity as locked out.
    """
    keys = {k.public_key: k for k in client.list_ledger_keys()}
    assert keys["OWNERKEY"].expire is None
    assert keys["OWNERKEY"].is_expired is False


def test_a_lapsed_key_reads_as_expired(client):
    keys = {k.public_key: k for k in client.list_ledger_keys()}
    assert keys["LAPSEDKEY"].is_expired is True
    assert keys["AGENTKEY"].is_expired is False


def test_find_ledger_key_matches_across_representations(client):
    # The ledger stores the on-wire form; a caller holds the tagged one.
    assert client.find_ledger_key("falcon-512:AGENTKEY") is not None
    assert client.find_ledger_key("NOTAKEY") is None


def test_authorities_come_from_the_meta_doc_not_the_plain_stream(monkeypatch):
    """Pins the two-read join.

    Authorities live on `/console/stream/<id>:stream`, a SEPARATE gateway read
    from the plain `/console/stream/<id>` state doc. A regression that reads
    authorities off the plain stream (or off the meta doc's `restrictions`)
    would see zero keys here, exactly the live bug this pins.
    """
    calls = []

    def _get(_gateways, path, **_kwargs):
        calls.append(path)
        if path.endswith(("%3Astream", ":stream")):
            return META
        return STREAM

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    keys = VarnirClient(identity=IDENTITY).list_ledger_keys()

    assert {k.public_key for k in keys} == {"OWNERKEY", "AGENTKEY", "LAPSEDKEY"}
    # Both reads actually happened, against distinct paths.
    assert any(c.endswith(("%3Astream", ":stream")) for c in calls)
    assert any(not c.endswith(("%3Astream", ":stream")) for c in calls)


def test_list_ledger_keys_fails_closed_on_an_unreadable_meta_doc(monkeypatch):
    """A node's not-found/error reply must not read as "no keys"."""

    def _get(_gateways, path, **_kwargs):
        if path.endswith(("%3Astream", ":stream")):
            return {"notFound": True}
        return STREAM

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=IDENTITY).list_ledger_keys()
    assert excinfo.value.code is VarnirErrorCode.NOT_FOUND


def test_list_ledger_keys_fails_closed_on_an_unreadable_state_doc(monkeypatch):
    def _get(_gateways, path, **_kwargs):
        if path.endswith(("%3Astream", ":stream")):
            return META
        return "some plain-text error"

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=IDENTITY).list_ledger_keys()
    assert excinfo.value.code is VarnirErrorCode.NOT_FOUND


def test_an_authority_with_no_hash_falls_back_to_sha256_of_its_public_key(monkeypatch):
    """Matches ActiveCrypto.Hash.getHash(public)'s default algorithm/encoding -
    the key Varnir.Keys' commit() writes state.restrictions under."""
    import hashlib

    unhashed_public = "UNHASHEDKEY"
    key_hash = hashlib.sha256(unhashed_public.encode("utf-8")).hexdigest()

    meta = {
        "authorities": [
            {"public": unhashed_public, "type": "falcon-512", "stake": 0, "label": "proposer"},
        ]
    }
    state = {"restrictions": {key_hash: {"scopes": ["invoices:create"], "policy": None}}}

    def _get(_gateways, path, **_kwargs):
        return meta if path.endswith(("%3Astream", ":stream")) else state

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    keys = VarnirClient(identity=IDENTITY).list_ledger_keys()
    assert len(keys) == 1
    assert keys[0].scopes == ["invoices:create"]


def test_for_public_key_derives_the_identity_without_a_call():
    c = VarnirClient.for_public_key("0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc")
    assert len(c.identity) == 64
    assert c.config.name == "testnet"


@pytest.mark.parametrize(
    "reply, expected",
    [({"exists": True}, True), ({"exists": False}, False), ({"notFound": True, "code": "LEVEL_NOT_FOUND"}, False)],
)
def test_identity_exists_asks_the_exists_route_and_never_trusts_a_not_found_body(monkeypatch, reply, expected):
    paths = []

    def _get(_gateways, path, **_kwargs):
        paths.append(path)
        return reply

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    client = VarnirClient(identity="a" * 64)
    assert client.identity_exists() is expected
    assert paths == [f"/identity/{'a' * 64}/exists"]
