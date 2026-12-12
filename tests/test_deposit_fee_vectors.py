"""Cross-language conformance for the tenant deposit fee.

``tests/vectors/deposit-fee.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-deposit-fee.ts`` (run instructions in its header).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.tenant_tag import deposit_fee_charged, parse_deposit_fee_rule, quote_deposit_fee

VECTORS = json.loads((Path(__file__).parent / "vectors" / "deposit-fee.json").read_text())


def test_every_vector_case_is_driven():
    """Exact guards: a regenerated file with fewer or more cases fails here."""
    assert len(VECTORS["quotes"]) == 33
    assert len(VECTORS["charged"]) == 43
    assert len(VECTORS["parses"]) == 32


@pytest.mark.parametrize("case", VECTORS["quotes"], ids=lambda c: c["name"])
def test_quote(case):
    if isinstance(case["expected"], dict):
        with pytest.raises(ValueError):
            quote_deposit_fee(case["rule"], case["assetKey"], case["amount"], case["first"])
    else:
        assert quote_deposit_fee(case["rule"], case["assetKey"], case["amount"], case["first"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["charged"], ids=lambda c: c["name"])
def test_charged(case):
    got = deposit_fee_charged(case["wallet"], case["current"], case["ceiling"], case["assetKey"], case["amount"])
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTORS["parses"], ids=lambda c: c["name"])
def test_parse(case):
    assert parse_deposit_fee_rule(case["state"]) == case["expected"]
