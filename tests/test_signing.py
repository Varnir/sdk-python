"""Byte-for-byte signature parity with the TypeScript client.

This is the strongest conformance check in the package, and the one that
matters most: it pins the ACTUAL signing path rather than a description of it.
Everything else in this SDK can be right while this is wrong, and the result
is a transaction the ledger refuses with 1220 "Signature Incorrect" - a message
that says nothing about why.

Comparison is possible at all because classical signing is RFC 6979
DETERMINISTIC: the same (message, key) pair reproduces the same bytes in any
correct implementation. A random-k implementation would still produce valid
signatures but could not be compared, which is exactly why the core contract
recommends deterministic signing in every port.

Post-quantum signing is NOT deterministic (core contract section 2.5), so it
cannot be vector-compared this way - it is checked by sign-then-verify instead,
and only when liboqs is present.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from varnir.signing import (
    public_key_for_private_key,
    sign_payload,
    verify_payload,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "core.json").read_text())
SIGNING = VECTORS["signing"]


def test_public_key_derivation_matches_typescript():
    """Compressed (33-byte) form. The uncompressed form is supported nowhere."""
    derived = public_key_for_private_key(SIGNING["privateKey"])
    assert derived == SIGNING["publicKey"]
    # 0x + 66 hex chars = 33 bytes compressed.
    assert len(derived) == 68


@pytest.mark.parametrize(
    "case", SIGNING["cases"], ids=lambda c: repr(c["message"])[:32]
)
def test_signature_is_byte_identical_to_typescript(case):
    """If this fails, the ledger will refuse transactions this SDK signs."""
    assert sign_payload(case["message"], SIGNING["privateKey"]) == case["signature"]


@pytest.mark.parametrize(
    "case", SIGNING["cases"], ids=lambda c: repr(c["message"])[:32]
)
def test_typescript_signatures_verify_here(case):
    """The other direction: bytes signed by the TS client verify in Python."""
    assert verify_payload(case["message"], case["signature"], SIGNING["publicKey"])


def test_a_tampered_message_does_not_verify():
    case = SIGNING["cases"][1]
    assert not verify_payload(
        case["message"] + " ", case["signature"], SIGNING["publicKey"]
    )


def test_a_malformed_signature_is_false_not_an_exception():
    """A caller asked a yes/no question and should get one."""
    assert not verify_payload("{}", "not-base64!!", SIGNING["publicKey"])


def test_a_high_s_signature_still_verifies():
    """The opposite mistake to low-S signing, and the more dangerous one.

    The ledger verifies through OpenSSL, which accepts either form, and it
    PRODUCES high-S signatures freely - seven of the twelve published
    cross-language vectors are high-S. A verifier that enforces low-S therefore
    refuses signatures the chain itself honours, on roughly half of traffic,
    which presents as intermittent auth failure rather than a signature-format
    problem.

    This project made exactly that mistake once, in ``chain-client``'s
    ``manual-sign.ts``. It was invisible until a signer that does not normalise
    appeared, so the high form is constructed here rather than waited for.
    """
    import base64

    import ecdsa
    from ecdsa.util import sigdecode_der, sigencode_der

    case = SIGNING["cases"][0]
    order = ecdsa.SECP256k1.order
    r, s = sigdecode_der(base64.b64decode(case["signature"]), order)

    high_s = base64.b64encode(sigencode_der(r, order - s, order)).decode("ascii")
    assert high_s != case["signature"], "the fixture must actually differ"

    assert verify_payload(case["message"], high_s, SIGNING["publicKey"]), (
        "verification must stay permissive about s - the ledger produces high-S"
    )


def test_bare_and_0x_private_keys_sign_identically():
    """The spec says accept both spellings for interop."""
    bare = SIGNING["privateKey"][2:]
    assert sign_payload("{}", bare) == sign_payload("{}", SIGNING["privateKey"])
