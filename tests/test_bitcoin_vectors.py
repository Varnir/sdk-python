"""Bitcoin conformance: addresses and network families are generated FROM
btc-core and the network registry (``tests/vectors/generate-bitcoin.ts``), and
amounts at 8 dp are in core.json. A failure means this port accepts or refuses
an address btc-core does not, which is a payout to the wrong place or a refused
valid one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir import (
    VarnirError,
    VarnirErrorCode,
    decode_btc_address,
    is_valid_btc_address,
    network_family,
    normalise_btc_address,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "bitcoin.json").read_text())
ADDRESSES = VECTORS["addresses"]


def test_the_vectors_are_not_empty():
    assert len(ADDRESSES) >= 20
    assert any(c["ok"] for c in ADDRESSES) and any(not c["ok"] for c in ADDRESSES)


@pytest.mark.parametrize("case", ADDRESSES, ids=lambda c: f"{c['network']}:{c['input'][:24]}")
def test_address(case):
    if case["ok"]:
        decoded = decode_btc_address(case["network"], case["input"])
        assert decoded.address == case["normalised"]
        assert decoded.type == case["type"]
        assert decoded.hash.hex() == case["hash"]
        assert normalise_btc_address(case["network"], case["input"]) == case["normalised"]
        assert is_valid_btc_address(case["network"], case["input"])
    else:
        assert not is_valid_btc_address(case["network"], case["input"])
        with pytest.raises(VarnirError) as e:
            normalise_btc_address(case["network"], case["input"])
        assert e.value.code == VarnirErrorCode.VALIDATION


def test_families_match_the_registry():
    families = VECTORS["families"]
    assert any(f["family"] == "bitcoin" for f in families)
    for f in families:
        assert network_family(f["canonical"]) == f["family"]
        assert network_family(f["ledger"]) == f["family"]
    assert network_family("btc-testnet4") == "bitcoin"
    assert network_family("nope") is None
