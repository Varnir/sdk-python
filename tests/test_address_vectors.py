"""send() destination validation: the vectors are generated FROM the TypeScript
reference (``tests/vectors/generate-addresses.ts``). An invalid address must be
refused with VALIDATION before any lookup, signature or request."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from varnir import VarnirError, VarnirErrorCode, is_valid_l1_address, l1_address_problem
from varnir.address import keccak256
from varnir.client import VarnirClient

VECTORS = json.loads((Path(__file__).parent / "vectors" / "addresses.json").read_text())
CASES = VECTORS["cases"]
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"


def test_keccak256_matches_the_reference():
    assert len(VECTORS["keccak"]) >= 5
    for k in VECTORS["keccak"]:
        assert keccak256(k["input"].encode()).hex() == k["hex"], k["input"][:10]


def test_vectors_present():
    assert len(CASES) >= 30


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c['network']}:{c['why']}:{c['address'][:12]}")
def test_validator(case):
    assert is_valid_l1_address(case["network"], case["address"]) is case["ok"]
    assert (l1_address_problem(case["network"], case["address"]) is None) is case["ok"]


SEND_CHAINS = {"sep", "tbnb", "base-sepolia", "polygon-amoy", "niles", "btc-testnet4", "btc-signet", "sol", "soldev"}


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if not c["ok"] and c["network"] in SEND_CHAINS],
    ids=lambda c: f"{c['network']}:{c['why']}",
)
@pytest.mark.parametrize("settlement", ["auto", "l1", "ledger"])
def test_send_refuses_before_any_request(monkeypatch, case, settlement):
    # An identity id is a ledger target under auto/ledger; only "l1" treats it as an address.
    if re.fullmatch("[0-9a-f]{64}", case["address"]) and settlement != "l1":
        pytest.skip("identity id settles on the ledger")
    calls = []

    def boom(*args, **kwargs):
        calls.append(args)
        raise AssertionError("a request was made for an invalid address")

    monkeypatch.setattr("varnir.client.gateway_get", boom)
    monkeypatch.setattr("varnir.client.send_to_any_node", boom)
    client = VarnirClient(identity=ID, network="testnet", private_key=KEY)
    with pytest.raises(VarnirError) as e:
        client.send(chain=case["network"], to=case["address"], amount="1", settlement=settlement)
    assert e.value.code == VarnirErrorCode.VALIDATION
    assert calls == []


@pytest.mark.parametrize("settlement", ["auto", "l1", "ledger"])
def test_send_with_no_destination_is_refused(monkeypatch, settlement):
    def boom(*args, **kwargs):
        raise AssertionError("a request was made")

    monkeypatch.setattr("varnir.client.gateway_get", boom)
    monkeypatch.setattr("varnir.client.send_to_any_node", boom)
    client = VarnirClient(identity=ID, network="testnet", private_key=KEY)
    with pytest.raises(VarnirError) as e:
        client.send(chain="niles", amount="1", settlement=settlement)
    assert e.value.code == VarnirErrorCode.VALIDATION


REGRESSIONS = VECTORS["regressions"]


@pytest.mark.parametrize("r", REGRESSIONS, ids=lambda r: r["id"])
def test_regression_stays_refused(monkeypatch, r):
    """Each of these was once accepted, or was flagged in review. They must stay refused, with no request."""

    def boom(*args, **kwargs):
        raise AssertionError("a request was made")

    monkeypatch.setattr("varnir.client.gateway_get", boom)
    monkeypatch.setattr("varnir.client.send_to_any_node", boom)
    client = VarnirClient(identity=ID, network="testnet", private_key=KEY)
    with pytest.raises(VarnirError) as e:
        client.send(chain=r["network"], to=r["address"], amount="1", settlement=r["settlement"])
    assert e.value.code == VarnirErrorCode.VALIDATION, r["id"]
