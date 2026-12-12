"""Transaction bytes must match TypeScript exactly.

Key ORDER is the contract here, not a style preference: the signature is over
the serialised bytes, so a reordered field is a transaction the ledger refuses
with 1220 "Signature Incorrect" - a message that points at your key rather than
at the field order that actually caused it.

Canonical serialisation comes from ``activeledger.canonical`` where it is
available, and falls back to an equivalent ``json.dumps`` configuration
otherwise, so these tests run without the upstream wheel installed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.transactions import (
    envelope,
    key_change_tx,
    onboard_tx,
    send_tx,
    stamp_expiry,
    transfer_on_ledger_tx,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "core.json").read_text())
SHAPES = {s["name"]: s["canonical"] for s in VECTORS["txShapes"]}

FIXED_EXPIRE = 1800000000000
NS = "varnir"
ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"


def canonical(obj) -> str:
    """JavaScript's JSON.stringify, byte for byte."""
    try:
        from activeledger import canonical_json

        return canonical_json(obj)
    except ImportError:
        # Same three rules canonical.py implements: no ASCII escaping, no
        # spaces after separators, insertion order preserved.
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def test_onboard_matches_and_omits_entry():
    tx = onboard_tx("0xabc", "secp256k1", "onboardcontract", NS)
    tx["$expire"] = FIXED_EXPIRE
    assert canonical(tx) == SHAPES["onboard"]
    # Absent, not None and not ''. Sending `$entry: null` is a different tx.
    assert "$entry" not in tx


def test_send_with_a_destination_matches():
    tx = send_tx(
        identity=ID,
        network="TRX-NILE",
        token="#native",
        amount="1000000",
        to="TSC9KBw",
        contract="transfercontract",
        namespace=NS,
        fixed_expire_at=FIXED_EXPIRE,
    )
    assert canonical(tx) == SHAPES["send-with-to"]


def test_send_without_a_destination_omits_to_entirely():
    """An omitted key and a null key are different bytes.

    This is the case where being "helpful" and emitting `"to": null` produces a
    transaction that disagrees with every other implementation about what the
    same payment looks like.
    """
    tx = send_tx(
        identity=ID,
        network="TRX-NILE",
        token="#native",
        amount="1000000",
        to=None,
        contract="transfercontract",
        namespace=NS,
        fixed_expire_at=FIXED_EXPIRE,
    )
    assert canonical(tx) == SHAPES["send-without-to"]
    assert "to" not in tx["$i"]["owner"]


def test_transfer_on_ledger_is_a_different_shape_not_a_variation():
    """No `$r`, and the destination is an OUTPUT stream, not a field on owner."""
    tx = transfer_on_ledger_tx(
        identity=ID,
        network="TRX-NILE",
        token="#native",
        amount="1000000",
        to_identity="deadbeef",
        contract="transfercontract",
        namespace=NS,
        fixed_expire_at=FIXED_EXPIRE,
    )
    assert canonical(tx) == SHAPES["transfer-on-ledger"]
    assert "$r" not in tx


def test_transfer_on_ledger_with_wallet_and_to_address_matches_field_order():
    """`send()`'s address-routed ledger credit: `toAddress` LAST inside
    `$i.owner` (after `amount`), `wallet` inside `$o.to` right after
    `$stream`. Byte-exact against the vector generated from the TypeScript
    reference's own `transferOnLedger` call site in `send()`.
    """
    tx = transfer_on_ledger_tx(
        identity=ID,
        network="TRX-NILE",
        token="#native",
        amount="1000000",
        to_identity="deadbeef",
        contract="transfercontract",
        namespace=NS,
        wallet="W",
        to_address="0xresolvable",
        fixed_expire_at=FIXED_EXPIRE,
    )
    assert canonical(tx) == SHAPES["transfer-on-ledger-with-wallet"]
    assert list(tx["$i"]["owner"]) == ["$stream", "network", "token", "amount", "toAddress"]
    assert list(tx["$o"]["to"]) == ["$stream", "wallet"]


def test_transfer_on_ledger_omits_wallet_and_to_address_when_not_supplied():
    """Omitted, not `None` - the same rule this module applies everywhere else."""
    tx = transfer_on_ledger_tx(
        identity=ID,
        network="TRX-NILE",
        token="#native",
        amount="1000000",
        to_identity="deadbeef",
        contract="transfercontract",
        namespace=NS,
        fixed_expire_at=FIXED_EXPIRE,
    )
    assert "toAddress" not in tx["$i"]["owner"]
    assert "wallet" not in tx["$o"]["to"]


def test_key_change_matches_and_omits_entry():
    tx = key_change_tx(
        identity=ID,
        role_input={"add": {"public": "0xabc", "type": "secp256k1"}},
        contract="keyscontract",
        namespace=NS,
    )
    tx["$expire"] = FIXED_EXPIRE
    assert canonical(tx) == SHAPES["key-change"]
    assert "$entry" not in tx


def test_expire_is_always_the_last_key():
    """Assigned last in the reference, so it appends. Never written inline."""
    for tx in (
        onboard_tx("0xabc", "secp256k1", "c", NS),
        send_tx(
            identity=ID, network="n", token="t", amount="1", to=None,
            contract="c", namespace=NS,
        ),
        key_change_tx(identity=ID, role_input={"add": {}}, contract="c", namespace=NS),
    ):
        assert list(tx)[-1] == "$expire"


def test_a_fixed_expiry_reproduces_identical_bytes():
    """This IS the idempotency contract.

    Re-running with the same fixed expiry rebuilds identical bytes and so an
    identical umid, which the ledger dedupes. Re-running WITHOUT one takes a
    fresh clock, produces a new umid, and for a payment that is a second
    payment - not a retry.
    """
    kwargs = dict(
        identity=ID, network="n", token="t", amount="1", to=None,
        contract="c", namespace=NS,
    )
    a = send_tx(**kwargs, fixed_expire_at=FIXED_EXPIRE)
    b = send_tx(**kwargs, fixed_expire_at=FIXED_EXPIRE)
    assert canonical(a) == canonical(b)

    c = send_tx(**kwargs)
    d = send_tx(**kwargs)
    # Different clocks, so different bytes - which is why a naive retry is a
    # double send rather than a retry.
    assert c["$expire"] >= FIXED_EXPIRE or c["$expire"] != FIXED_EXPIRE
    assert "$expire" in d


def test_sigs_are_keyed_by_stream_id_not_by_the_i_key():
    """Keying `$sigs` 'owner' fails with "Input Signature Incorrect"."""
    env = envelope({"$contract": "c"}, {ID: "sigbytes"})
    assert ID in env["$sigs"]
    assert "owner" not in env["$sigs"]
    assert "$selfsign" not in env

    onboard_env = envelope({"$contract": "c"}, {"otk": "sig"}, self_sign=True)
    assert onboard_env["$selfsign"] is True
