"""Cross-language conformance: this SDK must agree with the TypeScript one.

``tests/vectors/core.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate.ts``. That direction is the point - these check this
package against what actually ships to callers today, not against a second
reading of the spec.

A failure here is not a broken test. It means the two SDKs have drifted, and a
drift in any of these four areas is a real defect:

* **amounts** - a wrong raw value moves the wrong amount of money
* **network codes** - a wrong ledger code addresses a different asset
* **error codes** - a caller branches on the wrong outcome
* **chain config** - wrong decimals corrupts every amount on that chain

Regenerate with (in the Varnir monorepo, which keeps the generators)::

    pnpm --filter @varnir/chain-client build
    cd <the TypeScript SDK's folder>
    npx tsx ../sdk-python/tests/vectors/generate.ts > ../sdk-python/tests/vectors/core.json
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir import (
    chain_config,
    classify_rejection_message,
    from_raw_amount,
    parse_repeat_refusal,
    to_ledger_code,
    to_raw_amount,
)
from varnir.errors import VarnirErrorCode
from varnir.keys import compute_identity, key_type_of, on_wire_public_key
from varnir.transport import LedgerRejection

VECTORS = json.loads((Path(__file__).parent / "vectors" / "core.json").read_text())


@pytest.mark.parametrize("case", VECTORS["toRawAmount"], ids=lambda c: f"{c['amount']}@{c['decimals']}")
def test_to_raw_amount_matches_typescript(case):
    assert to_raw_amount(case["amount"], case["decimals"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["fromRawAmount"], ids=lambda c: f"{c['raw']}@{c['decimals']}")
def test_from_raw_amount_matches_typescript(case):
    assert from_raw_amount(case["raw"], case["decimals"]) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["chains"], ids=lambda c: c["alias"])
def test_chain_config_matches_typescript(case):
    cfg = chain_config(case["alias"])
    assert cfg.ledger_code == case["ledgerCode"]
    assert cfg.native_decimals == case["nativeDecimals"]
    assert cfg.native_symbol == case["nativeSymbol"]
    assert cfg.native_send_gas_reserve == case["nativeSendGasReserve"]


@pytest.mark.parametrize("case", VECTORS["toLedgerCode"], ids=lambda c: c["input"])
def test_to_ledger_code_matches_typescript(case):
    # Includes the mixed-case 'tBNB'. If this ever "tidies" to 'TBNB' it is
    # addressing a different asset - see core-contract section 10.2.
    assert to_ledger_code(case["input"]) == case["expected"]


@pytest.mark.parametrize(
    "case", VECTORS["classifyRejectionMessage"], ids=lambda c: c["message"][:40]
)
def test_error_classification_matches_typescript(case):
    assert classify_rejection_message(case["message"]).value == case["expected"]


@pytest.mark.parametrize(
    "case", VECTORS["keyTypeAndIdentity"], ids=lambda c: c["publicKey"][:24]
)
def test_identity_and_on_wire_match_typescript(case):
    """The preimage is the ON-WIRE key plus 'identity'.

    Hashing the bare tagged key instead yields a valid-LOOKING stream id for an
    identity that does not exist - a failure that surfaces as "not found" a long
    way from its cause. This vector is here because the port got it wrong first
    time.
    """
    assert on_wire_public_key(case["publicKey"]) == case["onWire"]
    assert compute_identity(case["publicKey"]) == case["identity"]


def test_repeat_refusals_parse_like_typescript():
    for case in VECTORS["repeatRefusals"]:
        got = parse_repeat_refusal(case["message"])
        expected = case["prior"]
        if expected is None:
            assert got is None, case["message"]
        else:
            assert got == (expected["priorUmid"], expected["priorAt"]), case["message"]
            err = LedgerRejection(case["message"])
            assert err.code == VarnirErrorCode.REPEAT_PAYMENT
            assert (err.prior_umid, err.prior_at) == (
                expected["priorUmid"],
                expected["priorAt"],
            )


def test_key_type_of_tags():
    assert key_type_of("0xabc") == "secp256k1"
    assert key_type_of("abc") == "secp256k1"
    assert key_type_of("falcon-512:AAA:BBB") == "falcon-512"
    assert key_type_of("ml-dsa-65:AAA:BBB") == "ml-dsa-65"


# --- the chain table is the embedded network registry ------------------------

NETWORKS_JSON = Path(__file__).parent / "vectors" / "networks.json"


def test_embedded_networks_json_is_the_generated_one():
    # src/varnir/networks.json is what ships; tests/vectors/networks.json is
    # what generate.ts wrote from @varnir/network-codes. Byte for byte.
    from varnir import networks as networks_module

    embedded = Path(networks_module.__file__).with_name("networks.json")
    assert embedded.read_bytes() == NETWORKS_JSON.read_bytes()


def test_chain_table_equals_networks_json():
    from varnir.networks import CHAINS, _chains_from_registry

    assert CHAINS == _chains_from_registry(json.loads(NETWORKS_JSON.read_text())["networks"])
    # The reference's chains, in the reference's order.
    assert list(CHAINS) == [c["alias"] for c in VECTORS["chains"]]


def test_testnet_chain_list_is_unchanged():
    from varnir.config import NETWORKS

    # btc-testnet4 is on hold (disabled) since 2026-10-02, so it is not a chain.
    assert NETWORKS["testnet"].chains == ["sep", "niles", "tbnb", "base-sepolia", "arb-sepolia", "polygon-amoy", "btc-signet"]


def test_arb_sepolia_is_a_named_chain_with_its_own_code_on_the_ledger():
    from varnir.networks import VarnirChain, chain_config, to_ledger_code

    assert VarnirChain.ARB_SEPOLIA == "arb-sepolia"
    assert chain_config(VarnirChain.ARB_SEPOLIA).ledger_code == "arb-sepolia"
    assert to_ledger_code("ARB-SEPOLIA") == "arb-sepolia"


def test_polygon_amoy_is_a_named_chain_with_its_own_code_on_the_ledger():
    from varnir.networks import CHAINS, VarnirChain, chain_config, to_ledger_code

    assert VarnirChain.POLYGON_AMOY == "polygon-amoy"
    assert chain_config(VarnirChain.POLYGON_AMOY).ledger_code == "polygon-amoy"
    assert CHAINS["polygon-amoy"].native_symbol == "POL"
    assert to_ledger_code("POLYGON-AMOY") == "polygon-amoy"


def test_base_sepolia_is_a_named_chain_with_its_own_code_on_the_ledger():
    # Gate G5 (2026-09-29): the first Phase C pool. Its ledger code is its own
    # lower-case code, not an upper-cased guess.
    from varnir.networks import CHAINS, VarnirChain, chain_config, to_ledger_code, to_registry_network_key

    assert VarnirChain.BASE_SEPOLIA == "base-sepolia"
    assert chain_config(VarnirChain.BASE_SEPOLIA).ledger_code == "base-sepolia"
    assert CHAINS["base-sepolia"].pool_symbol == "eth"
    assert to_ledger_code("BASE-SEPOLIA") == "base-sepolia"
    assert to_registry_network_key("base-sepolia") == "BASE-SEPOLIA"


def test_an_enabled_production_entry_is_not_an_sdk_chain():
    # generate.ts lists enabled TESTNET entries with a pool; the port must too.
    from varnir.networks import _chains_from_registry

    networks = json.loads(NETWORKS_JSON.read_text())["networks"]
    flipped = [dict(n, enabled=True) if n["canonical"] == "eth" else n for n in networks]
    assert "eth" not in _chains_from_registry(flipped)
