"""``send()`` and ``transfer_on_ledger()`` take a HUMAN DECIMAL amount, exactly
like the TypeScript reference (``src/varnir-client.ts``
``send``/``transferOnLedger``, and ``toRawAmount`` in ``networks.ts``).

Decimals come from the chain's native decimals (for the chain's own asset) or
from the on-ledger token registry (for a token) - never guessed, and refused
outright when the registry does not describe the token.

Scaling happens EXACTLY ONCE per call. ``send()``'s ledger route delegates to
``transfer_on_ledger()`` with the caller's original decimal amount untouched -
scaling only inside ``transfer_on_ledger()`` - so a decimal amount must not be
scaled a second time on that path.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from varnir.client import VarnirClient
from varnir.errors import VarnirError, VarnirErrorCode

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
RECIPIENT_IDENTITY = "f" * 64

#: The testnet token registry's own stream id (see config.py NETWORKS).
REGISTRY = "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0"
#: 40 hex chars, no 0x - a registry token address, described at 6 decimals.
TOKEN_ADDRESS = "9b28202c90af764ffa36279857a6d7cd928bb06c"

REGISTRY_DOC: Dict[str, Any] = {
    "tokens": {
        "TRX-NILE": {TOKEN_ADDRESS: {"symbol": "USDT", "decimals": 6}},
    }
}


def make_client() -> VarnirClient:
    return VarnirClient(identity=ID, network="testnet", private_key=KEY)


@pytest.fixture
def sent(monkeypatch) -> List[Dict[str, Any]]:
    """Captures each submitted ``$tx`` - what actually goes on the wire."""
    bodies: List[Dict[str, Any]] = []

    def _submit(_nodes, body, **_kw):
        tx = json.loads(body)["$tx"] if isinstance(body, str) else body["$tx"]
        bodies.append(tx)
        return {"$umid": f"umid-{len(bodies)}", "$streams": {"new": []}}

    def _get(_gateways, path, **_kw):
        if REGISTRY in path:
            return REGISTRY_DOC
        # Any other read (a wallet-by-address lookup, a proposal check) -
        # benign for these tests, which drive settlement='l1'/'ledger' or an
        # identity `to` directly.
        return {}

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
    return bodies


def test_native_amount_scaled_by_chain_decimals(sent):
    """'0.001' on Sepolia (18dp) -> raw 1000000000000000, exactly the
    TS reference's own worked example."""
    make_client().send(chain="sep", amount="0.001", to="0x000000000000000000000000000000000000dead", settlement="l1")
    assert sent[0]["$i"]["owner"]["amount"] == "1000000000000000"


def test_registry_token_amount_scaled_by_its_own_decimals(sent):
    """A registry token at 6 decimals: '2.5' -> '2500000', not the chain's
    own native decimals."""
    make_client().transfer_on_ledger(
        chain="niles",
        amount="2.5",
        to_identity=RECIPIENT_IDENTITY,
        token=f"0x{TOKEN_ADDRESS}",
    )
    tx = sent[0]
    assert tx["$i"]["owner"]["amount"] == "2500000"
    assert tx["$i"]["owner"]["token"] == TOKEN_ADDRESS


def test_more_fraction_digits_than_the_asset_supports_are_refused(sent):
    """Niles' native asset is 6dp - a 7th fraction digit can't be represented
    and must not be silently truncated."""
    with pytest.raises(ValueError, match="decimal places"):
        make_client().send(chain="niles", amount="1.1234567", to="TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", settlement="l1")
    assert sent == []


def test_an_amount_that_rounds_to_zero_is_refused(sent):
    with pytest.raises(ValueError, match="rounds to zero"):
        make_client().transfer_on_ledger(
            chain="niles",
            amount="0",
            to_identity=RECIPIENT_IDENTITY,
            token=f"0x{TOKEN_ADDRESS}",
        )
    assert sent == []


def test_a_token_absent_from_the_registry_is_refused_rather_than_misscaled(sent):
    unknown = "0x" + "ab" * 20
    with pytest.raises(VarnirError) as excinfo:
        make_client().send(chain="niles", amount="1", to="TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", token=unknown, settlement="l1")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert "not in the token registry for niles" in str(excinfo.value.message)
    assert "decimals are unknown" in str(excinfo.value.message)
    assert sent == []


def test_sends_ledger_route_scales_the_decimal_amount_exactly_once(sent):
    """send() routed to transfer_on_ledger() must forward the ORIGINAL
    decimal amount, not something already scaled - else this would be scaled
    twice and the raw value would be wildly wrong (or refused outright as
    'not a plain decimal')."""
    result = make_client().send(chain="sep", amount="0.001", to=RECIPIENT_IDENTITY)
    assert len(sent) == 1
    assert sent[0]["$i"]["owner"]["amount"] == "1000000000000000"
    assert result.settled_on == "ledger"
