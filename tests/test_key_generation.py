"""Generating keys, classical and post-quantum.

Post-quantum signing already worked here - Python was the only port that had
it - but there was no way to CREATE a key, so an identity had to be generated
somewhere else and carried in. That is the gap these cover.

The post-quantum cases skip rather than fail without liboqs, because it is an
opt-in extra by design: requiring a C compiler, CMake and OpenSSL headers to
`pip install` a client SDK would be close to unusable. A skip says "not
installed"; a failure would say "broken", and they are different claims.
"""

from __future__ import annotations

import pytest

from varnir.keys import (
    POST_QUANTUM_KEY_TYPES,
    KeyType,
    VarnirKey,
    compute_identity,
    generate_key,
    key_type_of,
    on_wire_public_key,
)
from varnir.signing import public_key_for_private_key, sign_payload, verify_payload


def _pq_available() -> bool:
    try:
        generate_key(KeyType.FALCON_512)
    except Exception:
        return False
    return True


requires_pq = pytest.mark.skipif(
    not _pq_available(), reason="post-quantum needs the [pq] extra (liboqs)"
)


def test_a_generated_classical_key_is_compressed_hex_and_round_trips():
    key = generate_key(KeyType.SECP256K1)

    assert key.key_type == KeyType.SECP256K1
    assert key.public_key.startswith("0x")
    # 0x + 66 hex chars = 33 bytes. The uncompressed form hashes to a DIFFERENT
    # identity id, so emitting it would silently address another identity.
    assert len(key.public_key) == 68
    assert public_key_for_private_key(key.private_key) == key.public_key

    signature = sign_payload("{}", key.private_key)
    assert verify_payload("{}", signature, key.public_key)


def test_generation_defaults_to_the_type_the_ledger_onboards_with():
    """Falcon-512 is the onboarding default, so it is this function's too."""
    assert KeyType.FALCON_512 == "falcon-512"
    # Asserted without generating, so this holds with or without liboqs.
    import inspect

    assert inspect.signature(generate_key).parameters["key_type"].default == KeyType.FALCON_512


def test_an_unknown_key_type_is_refused_rather_than_guessed():
    with pytest.raises(ValueError) as excinfo:
        generate_key("ed25519")
    assert "unknown key type" in str(excinfo.value)


def test_every_generated_key_is_different():
    # A generator returning a constant would pass every other test here.
    keys = [generate_key(KeyType.SECP256K1).private_key for _ in range(5)]
    assert len(set(keys)) == len(keys)


@requires_pq
@pytest.mark.parametrize("key_type", POST_QUANTUM_KEY_TYPES)
def test_a_generated_post_quantum_key_signs_and_verifies(key_type):
    key = generate_key(key_type)

    # The SDK's own encoding: one opaque string that says what it is.
    assert key.private_key.startswith(f"{key_type}:")
    assert key.public_key.startswith(f"{key_type}:")
    assert key_type_of(key.private_key) == key_type
    assert key.is_post_quantum

    message = '{"$contract":"c","amount":"1500000"}'
    signature = sign_payload(message, key.private_key)

    assert verify_payload(message, signature, key.public_key)
    assert not verify_payload(message + " ", signature, key.public_key)


@requires_pq
@pytest.mark.parametrize("key_type", POST_QUANTUM_KEY_TYPES)
def test_post_quantum_signing_is_hedged_and_must_never_be_compared(key_type):
    """Why there are no byte vectors for this path, asserted rather than assumed."""
    key = generate_key(key_type)

    first = sign_payload("{}", key.private_key)
    second = sign_payload("{}", key.private_key)

    assert first != second
    assert verify_payload("{}", first, key.public_key)
    assert verify_payload("{}", second, key.public_key)


@requires_pq
def test_a_generated_post_quantum_key_round_trips_through_from_private():
    """The private string carries both halves, so the public one is readable."""
    key = generate_key(KeyType.FALCON_512)
    parsed = VarnirKey.from_private(key.private_key)

    assert parsed.key_type == KeyType.FALCON_512
    assert parsed.public_key == key.public_key


@requires_pq
def test_an_identity_derives_from_a_post_quantum_key_without_a_network_call():
    key = generate_key(KeyType.FALCON_512)

    # The ON-WIRE public key is hashed, not the tagged form - so the tag must
    # come off first or the id is valid-looking and wrong.
    identity = compute_identity(key.public_key)
    assert len(identity) == 64
    assert identity == compute_identity(on_wire_public_key(key.public_key))
