"""The pure helpers, against ``core.json`` (generated from the TypeScript
reference): signed messages, address-poisoning lookalikes, payout status,
plan-limit refusals, where Advanced wallets are offered, the markets-access
text, tenant membership, order approval, recovery ids and the new-recipient
hold parsers.

Post-quantum signed messages are NOT in the vectors (Falcon-512 and ML-DSA-65
signatures are hedged, so no signature is byte-comparable across languages);
``test_post_quantum_signed_messages_sign_then_verify`` covers them by
sign-then-verify where the optional ``pq`` extra is installed.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from varnir import (
    advanced_offered_on,
    find_lookalike,
    markets_access_message,
    membership_master_of,
    order_needs_approval,
    parse_plan_limit,
    payout_status,
    recovery_ids,
    sign_message,
    signed_message_problem,
    signed_message_text,
    verify_message,
)
from varnir.errors import VarnirError, VarnirErrorCode
from varnir.payout_status import payout_status_of
from varnir.withdrawal_hold import (
    HOLD_CODE_PATTERN,
    HOLD_DISABLE_DELAY_MS,
    HOLD_LEARN_BATCH,
    HOLD_MAX_ATTEMPTS,
    HOLD_MS,
    hold_from_responses,
    hold_key_network,
    hold_kind_of_doc,
    is_plausible_hold_code,
    ledger_hold_key,
    normalise_hold_code,
    parse_instant_ms,
    parse_transfer_hold,
    read_withdrawal_hold_setting,
    withdrawal_hold_key,
)

CORE = json.loads((Path(__file__).parent / "vectors" / "core.json").read_text())
HOLD = CORE["withdrawalHold"]
NOW = parse_instant_ms(HOLD["now"])


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


def _wire(value):
    """A dataclass as the reference's camelCase object."""
    if hasattr(value, "__dataclass_fields__"):
        return {_camel(k): _wire(v) for k, v in asdict(value).items()}
    return value


# -- signed messages --------------------------------------------------------------


def test_signed_message_constants():
    from varnir import MAX_SIGNED_MESSAGE_BYTES, SIGNED_MESSAGE_PREFIX

    assert SIGNED_MESSAGE_PREFIX == CORE["signedMessages"]["prefix"]
    assert MAX_SIGNED_MESSAGE_BYTES == CORE["signedMessages"]["maxBytes"]


@pytest.mark.parametrize("case", CORE["signedMessages"]["sign"], ids=lambda c: c["message"][:24])
def test_sign_message_matches_typescript(case):
    sm = CORE["signedMessages"]
    assert signed_message_text(case["message"]) == case["text"]
    # secp256k1 signatures are deterministic, so they are byte-comparable.
    assert sign_message(case["message"], sm["privateKey"]) == case["signature"]
    assert verify_message(case["message"], case["signature"], sm["publicKey"]) is True


@pytest.mark.parametrize("case", CORE["signedMessages"]["refuse"], ids=lambda c: c["message"][:24] or "empty")
def test_signed_message_refusals_match_typescript(case):
    assert signed_message_problem(case["message"]) == case["problem"]
    with pytest.raises(VarnirError) as excinfo:
        sign_message(case["message"], CORE["signedMessages"]["privateKey"])
    assert excinfo.value.code == VarnirErrorCode.VALIDATION


@pytest.mark.parametrize("case", CORE["signedMessages"]["verify"], ids=lambda c: (c["message"] or "empty")[:20])
def test_verify_message_matches_typescript(case):
    assert verify_message(case["message"], case["signature"], case["publicKey"]) is case["expected"]


def test_signed_message_length_is_utf8_bytes():
    assert signed_message_text("naïve").startswith(CORE["signedMessages"]["prefix"] + "6")


def _pq_available() -> bool:
    from varnir import generate_key

    try:
        generate_key("ml-dsa-65")
    except Exception:
        return False
    return True


# The repo's convention for the optional [pq] extra (see test_key_generation.py):
# the post-quantum cases skip rather than fail without liboqs.
requires_pq = pytest.mark.skipif(
    not _pq_available(), reason="post-quantum needs the [pq] extra (liboqs)"
)


@requires_pq
def test_post_quantum_signed_messages_sign_then_verify():
    from varnir import generate_key

    key = generate_key("ml-dsa-65")
    signature = sign_message("I control this wallet.", key.private_key)
    assert verify_message("I control this wallet.", signature, key.public_key) is True
    assert verify_message("I control this wallet!", signature, key.public_key) is False


# -- lookalikes, payout status, plan limits, markets ------------------------------


@pytest.mark.parametrize("case", CORE["findLookalike"], ids=lambda c: c["name"])
def test_find_lookalike_matches_typescript(case):
    got = find_lookalike(case["network"], case["candidate"], case["trusted"])
    assert (None if got is None else _wire(got)) == case["expected"]


@pytest.mark.parametrize("case", CORE["payoutStatus"], ids=lambda c: json.dumps(c["input"])[:50])
def test_payout_status_matches_typescript(case):
    assert _wire(payout_status_of(case["input"])) == case["expected"]
    keyword = payout_status(**{("refund_at" if k == "refundAt" else k): v for k, v in case["input"].items()})
    assert _wire(keyword) == case["expected"]


@pytest.mark.parametrize("case", CORE["parsePlanLimit"], ids=lambda c: json.dumps(c["body"])[:50])
def test_parse_plan_limit_matches_typescript(case):
    assert parse_plan_limit(case["body"]) == case["expected"]


@pytest.mark.parametrize("case", CORE["advancedOfferedOn"], ids=lambda c: f"{c['network']}-{c['environment']}")
def test_advanced_offered_on_matches_typescript(case):
    assert advanced_offered_on(case["network"], case["environment"]) is case["expected"]


@pytest.mark.parametrize("case", CORE["marketsAccessMessage"], ids=lambda c: c["action"])
def test_markets_access_message_matches_typescript(case):
    assert markets_access_message(case["fields"], case["action"]) == case["expected"]
    if case["action"] == "join":
        assert markets_access_message(case["fields"]) == case["expected"]


@pytest.mark.parametrize("case", CORE["membershipMasterOf"], ids=lambda c: json.dumps(c["tm"])[:40])
def test_membership_master_of_matches_typescript(case):
    assert membership_master_of(case["tm"]) == case["expected"]


@pytest.mark.parametrize("case", CORE["orderNeedsApproval"], ids=lambda c: c["name"])
def test_order_needs_approval_matches_typescript(case):
    assert order_needs_approval(case["state"], case["key"], case["give"]) is case["expected"]


@pytest.mark.parametrize("case", CORE["recoveryIds"], ids=lambda c: c["publicKey"][:14])
def test_recovery_ids_match_typescript(case):
    from varnir import VarnirClient

    ids = recovery_ids(case["publicKey"])
    assert (ids.record_id, ids.new_identity) == (case["recordId"], case["newIdentity"])
    static = VarnirClient.recovery_ids(case["publicKey"])
    assert static == ids


# -- the new-recipient hold ---------------------------------------------------------


def test_hold_constants_match_typescript():
    constants = HOLD["constants"]
    assert HOLD_MS == constants["holdMs"]
    assert HOLD_DISABLE_DELAY_MS == constants["disableDelayMs"]
    assert HOLD_MAX_ATTEMPTS == constants["maxAttempts"]
    assert HOLD_CODE_PATTERN.pattern == constants["codePattern"]
    assert HOLD_LEARN_BATCH == 20


@pytest.mark.parametrize("case", HOLD["withdrawalHoldKey"], ids=lambda c: c["address"][:10])
def test_withdrawal_hold_key_matches_typescript(case):
    assert withdrawal_hold_key(case["network"], case["address"]) == case["expected"]


@pytest.mark.parametrize("case", HOLD["ledgerHoldKey"], ids=lambda c: c["identity"][:6])
def test_ledger_hold_key_matches_typescript(case):
    assert ledger_hold_key(case["identity"]) == case["expected"]


@pytest.mark.parametrize("case", HOLD["holdKeyNetwork"], ids=lambda c: c["network"])
def test_hold_key_network_matches_typescript(case):
    assert hold_key_network(case["network"]) == case["expected"]


@pytest.mark.parametrize("case", HOLD["code"], ids=lambda c: c["code"] or "empty")
def test_hold_code_normalisation_matches_typescript(case):
    assert normalise_hold_code(case["code"]) == case["normalised"]
    assert is_plausible_hold_code(case["code"]) is case["plausible"]


@pytest.mark.parametrize("case", HOLD["holdKindOfDoc"], ids=lambda c: json.dumps(c["doc"])[:30])
def test_hold_kind_of_doc_matches_typescript(case):
    assert hold_kind_of_doc(case["doc"]) == case["expected"]


@pytest.mark.parametrize("case", HOLD["parseTransferHold"], ids=lambda c: c["name"])
def test_parse_transfer_hold_matches_typescript(case):
    got = parse_transfer_hold(case["raw"], case["fallback"], NOW)
    assert (None if got is None else _wire(got)) == case["expected"]


@pytest.mark.parametrize("case", HOLD["holdFromResponses"], ids=lambda c: c["name"])
def test_hold_from_responses_matches_typescript(case):
    got = hold_from_responses(case["responses"], case["kind"], NOW)
    assert (None if got is None else _wire(got)) == case["expected"]


@pytest.mark.parametrize("case", HOLD["readWithdrawalHoldSetting"], ids=lambda c: c["name"])
def test_read_withdrawal_hold_setting_matches_typescript(case):
    assert _wire(read_withdrawal_hold_setting(case["stream"], NOW)) == case["expected"]


# -- instants -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "ms"),
    [
        ("2099-01-01T00:00:00.000Z", 4070908800000),
        ("2020-01-01T00:00:00Z", 1577836800000),
        ("2020-01-01T01:00:00+01:00", 1577836800000),
        ("2020-01-01", 1577836800000),
        ("2020-01-01T00:00:00.5Z", 1577836800500),
        ("not a date", None),
        ("", None),
        (None, None),
        ("2020-13-01T00:00:00Z", None),
    ],
)
def test_parse_instant_ms(text, ms):
    assert parse_instant_ms(text) == ms
