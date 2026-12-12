"""``send()``'s payout speed: validated before anything goes out, reported on an
L1 withdrawal's result, and - only when the caller chose one explicitly -
recorded with Varnir's API by a signed, best-effort
``POST /api/withdrawals/speed`` that can never fail the send.

Ported from the TypeScript SDK's ``test/send-speed.test.ts`` (the reference,
at commit bc1072e), against this SDK's own seams: ``varnir.client.gateway_get``
and ``varnir.client.send_to_any_node`` for the ledger, ``urllib.request.urlopen``
for the API. No network access.

The signature check uses :func:`varnir.signing.verify_payload`, which delegates
to Activeledger's verifier - the same check the scanner's requireIdentityOwner
makes over ``"{route tag}\\n{timestamp}\\n{body}"``.
"""

from __future__ import annotations

import io
import json
import time
import urllib.error
from typing import Any, Dict, List, Optional

import pytest

from varnir import PAYOUT_SPEEDS, KeyPairHex, PayoutSpeed
from varnir.client import VarnirClient
from varnir.errors import VarnirError, VarnirErrorCode
from varnir.keys import KeyType, compute_identity, generate_key
from varnir.signing import verify_payload

OWN = generate_key(KeyType.SECP256K1)
IDENTITY = compute_identity(OWN.public_key)
RECIPIENT_IDENTITY = "f" * 64
EXTERNAL_ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
UMID = "a" * 64
PROPOSAL_STREAM = "b" * 64
ROUTE_TAG = "POST /api/withdrawals/speed"
CHAIN = "niles"


class _Response:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self) -> bytes:
        return self._raw


class Capture:
    def __init__(self) -> None:
        self.sent: List[Dict[str, Any]] = []
        self.speed_calls: List[Dict[str, Any]] = []
        self.lookups: List[str] = []


@pytest.fixture
def capture(monkeypatch):
    """Factory: ``capture(speed_replies=[...], proposal=False)``.

    ``speed_replies`` answer the speed record in order (the last repeats):
    an int status, or ``"network"`` for a connection failure.
    """
    # The 2 s production retry delay would make the 503 cases slow.
    monkeypatch.setattr(VarnirClient, "_withdrawal_speed_retry_delay", 0.001)

    def install(speed_replies: Optional[List[Any]] = None, proposal: bool = False) -> Capture:
        cap = Capture()
        replies = speed_replies or [200]

        def _get(_gateways, path, **_kw):
            cap.lookups.append(path)
            if "/wallets/by-address/" in path:
                raise VarnirError(VarnirErrorCode.NOT_FOUND, "not found")
            if path == f"/console/stream/{PROPOSAL_STREAM}":
                return {
                    "requiresTreasury": True,
                    "umid": UMID,
                    "request": {"network": "TRX-NILE", "token": "#native", "amount": "1000000", "to": EXTERNAL_ADDRESS},
                    "approved": None,
                    "expiresAt": "2999-01-01T00:00:00.000Z",
                }
            return {}

        def _submit(_nodes, body, **_kw):
            cap.sent.append(json.loads(body))
            new = [{"id": PROPOSAL_STREAM, "name": "proposal"}] if proposal else []
            return {"$umid": UMID, "$summary": {"commit": 1}, "$streams": {"new": new, "updated": []}}

        def _urlopen(request, timeout=None):
            assert request.full_url.endswith("/api/withdrawals/speed"), request.full_url
            cap.speed_calls.append(
                {
                    "url": request.full_url,
                    "method": request.get_method(),
                    "headers": {k.lower(): v for k, v in request.header_items()},
                    "body": request.data.decode("utf-8"),
                    "timeout": timeout,
                }
            )
            reply = replies[min(len(cap.speed_calls) - 1, len(replies) - 1)]
            if reply == "network":
                raise urllib.error.URLError("scanner down (simulated)")
            if 200 <= reply < 300:
                return _Response(reply, {"ok": True, "recorded": True})
            raise urllib.error.HTTPError(
                request.full_url, reply, "no", {}, io.BytesIO(b'{"error":"no"}')
            )

        monkeypatch.setattr("varnir.client.gateway_get", _get)
        monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
        monkeypatch.setattr("urllib.request.urlopen", _urlopen)
        return cap

    return install


def make_client() -> VarnirClient:
    return VarnirClient(identity=IDENTITY, network="testnet", private_key=OWN.private_key)


def test_payout_speeds_constant():
    assert PAYOUT_SPEEDS == ("economy", "standard", "instant")
    assert (PayoutSpeed.ECONOMY, PayoutSpeed.STANDARD, PayoutSpeed.INSTANT) == PAYOUT_SPEEDS


# --- An unknown speed is refused before anything goes out - even the lookup. ---


@pytest.mark.parametrize("bad", ["fast", "ECONOMY", "", 1, True, ["instant"]])
def test_unknown_speed_is_validation_and_nothing_is_sent(capture, bad):
    cap = capture()
    with pytest.raises(VarnirError) as excinfo:
        make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed=bad)
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert "speed" in str(excinfo.value)
    assert cap.sent == [] and cap.speed_calls == [] and cap.lookups == []


def test_unknown_speed_refused_on_a_ledger_bound_send_too(capture):
    cap = capture()
    with pytest.raises(VarnirError) as excinfo:
        make_client().send(chain=CHAIN, to=RECIPIENT_IDENTITY, amount="1", speed="warp")
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert cap.sent == []


def test_unknown_speed_refused_before_the_key_check(capture):
    """Even a read client gets the speed error, i.e. it is the first check."""
    capture()
    with pytest.raises(VarnirError) as excinfo:
        VarnirClient(identity=IDENTITY).send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="warp")
    assert "speed" in str(excinfo.value)


# --- Omitted: no extra request, speed defaults to economy, speed_recorded unset. ---


def test_omitted_speed_defaults_to_economy_and_sends_nothing_extra(capture):
    cap = capture()
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1")
    assert result.settled_on == "l1" and result.umid == UMID
    assert result.speed == "economy"
    assert cap.speed_calls == []
    assert result.speed_recorded is None


# --- Explicit: exactly one signed POST, body {umid, speed}. ---


@pytest.mark.parametrize("speed", ["economy", "standard", "instant"])
def test_explicit_speed_is_recorded_with_one_signed_post(capture, speed):
    cap = capture()
    before_ms = int(time.time() * 1000)
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed=speed)
    assert result.umid == UMID and result.settled_on == "l1"
    assert result.speed == speed
    assert result.speed_recorded is True
    assert len(cap.speed_calls) == 1
    call = cap.speed_calls[0]
    assert call["method"] == "POST"
    assert call["url"] == f"{make_client().config.api_base_url.rstrip('/')}/api/withdrawals/speed"
    # Exactly JSON.stringify({umid, speed}): that key order, no spaces.
    assert call["body"] == f'{{"umid":"{UMID}","speed":"{speed}"}}'
    assert call["body"] == json.dumps({"umid": UMID, "speed": speed}, separators=(",", ":"))
    assert call["headers"]["content-type"] == "application/json"
    assert call["timeout"] == 10.0
    public_key = call["headers"]["x-varnir-api-key"]
    timestamp = call["headers"]["x-varnir-timestamp"]
    signature = call["headers"]["x-varnir-signature"]
    # The identity's own onboarding key - what requireIdentityOwner demands.
    assert compute_identity(public_key) == IDENTITY
    assert timestamp.isdigit() and abs(int(timestamp) - before_ms) < 60_000  # ms, current
    assert verify_payload(f"{ROUTE_TAG}\n{timestamp}\n{call['body']}", signature, public_key)
    assert not verify_payload(f"POST /api/invoices\n{timestamp}\n{call['body']}", signature, public_key)
    # The speed is not part of the signed withdrawal.
    assert len(cap.sent) == 1 and "speed" not in json.dumps(cap.sent[0])


def test_explicit_speed_does_not_change_the_signed_tx(capture):
    cap = capture()
    make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", fixed_expire_at=1_900_000_000_000)
    make_client().send(
        chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", fixed_expire_at=1_900_000_000_000, speed="instant"
    )
    assert cap.sent[0]["$tx"] == cap.sent[1]["$tx"]


def test_accepts_the_payout_speed_constants(capture):
    capture()
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed=PayoutSpeed.STANDARD)
    assert result.speed == "standard" and result.speed_recorded is True


# --- Retries: 503 or a network error, once. ---


def test_503_then_200_is_retried_once_and_recorded(capture):
    cap = capture(speed_replies=[503, 200])
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="instant")
    assert result.umid == UMID
    assert len(cap.speed_calls) == 2
    assert result.speed_recorded is True
    assert cap.speed_calls[1]["body"] == cap.speed_calls[0]["body"]


def test_503_twice_gives_up_after_one_retry(capture):
    cap = capture(speed_replies=[503])
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="instant")
    assert len(cap.speed_calls) == 2
    assert result.speed_recorded is False and result.speed == "instant"


@pytest.mark.parametrize("status", [429, 401, 400])
def test_other_refusals_are_not_retried(capture, status):
    cap = capture(speed_replies=[status])
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="standard")
    assert len(cap.speed_calls) == 1
    assert result.speed_recorded is False and result.umid == UMID


def test_network_error_never_fails_the_send(capture):
    cap = capture(speed_replies=["network"])
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="standard")
    assert result.umid == UMID and result.settled_on == "l1"
    assert result.speed_recorded is False
    assert len(cap.speed_calls) == 2


def test_network_error_then_200_is_recorded(capture):
    capture(speed_replies=["network", 200])
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="standard")
    assert result.speed_recorded is True


def test_retry_waits_the_configured_delay(capture, monkeypatch):
    capture(speed_replies=[503])
    slept: List[float] = []
    monkeypatch.setattr("varnir.client.time.sleep", slept.append)
    monkeypatch.setattr(VarnirClient, "_withdrawal_speed_retry_delay", 2.0)
    make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="instant")
    assert slept == [2.0]


# --- Held for co-sign: nothing went out, so no speed and no request. ---


def test_proposal_carries_no_speed_and_records_nothing(capture):
    cap = capture(proposal=True)
    result = make_client().send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="instant")
    assert result.proposal is not None and result.proposal.id == PROPOSAL_STREAM
    assert cap.speed_calls == []
    assert result.speed is None and result.speed_recorded is None


# --- Ledger settlement ignores speed entirely. ---


def test_ledger_route_ignores_speed(capture):
    cap = capture()
    result = make_client().send(chain=CHAIN, to=RECIPIENT_IDENTITY, amount="1", speed="instant")
    assert result.settled_on == "ledger"
    assert cap.speed_calls == []
    assert result.speed is None and result.speed_recorded is None


# --- An attached API key does not replace the ledger key for the record. ---


def test_attached_api_key_does_not_sign_the_record(capture):
    cap = capture()
    other = generate_key(KeyType.SECP256K1)
    client = make_client()
    client.use_api_key(KeyPairHex(other.private_key, other.public_key))
    result = client.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1", speed="economy")
    assert cap.speed_calls[0]["headers"]["x-varnir-api-key"] == OWN.public_key
    assert result.speed_recorded is True
