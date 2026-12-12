"""Recovery phrases, gated on values generated outside Python.

Python cannot build a post-quantum key pair from a seed (liboqs has no
derandomised signature keygen), so for the post-quantum schemes this suite
cannot compare identities. It compares the thing Python *can* produce - the
algorithm seed - against the bytes ``@noble/hashes`` produces for the same
phrase in the TypeScript client.

That is the whole derivation up to the point Python stops, so a divergence in
the HKDF, the info string, the output length or upstream's BIP-39 would all
show up here. The seed is also the portable artifact: hand it to the .NET,
Kotlin or TypeScript SDK and you get the Varnir identity.

secp256k1 goes the whole way, so it is gated on the KEY itself - and on the
values Activeledger's **Go** SDK derives, not on this port agreeing with
itself. Two implementations agreeing is weak evidence when the same person
wrote both; a third language is what makes it evidence at all.
"""

import pytest

from varnir.keys import compute_identity
from varnir.recovery import (
    SEED_SIZES,
    derive_key_pair_from_phrase,
    derive_seed_from_phrase,
)

M1 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
M2 = "legal winner thank year wave sausage worth useful legal winner thank yellow"

# The activeledger-seed-v1 seeds for M1 - the scheme every Activeledger SDK
# shares, and the one this port derives.
#
#   HKDF-SHA512(bip39_seed, salt="", info="activeledger-seed-v1:<type>", n)
FALCON1_SEED = "7597192ca5697515d2ef5256e41c0c30ef705f1370c7ca9669ba732d83f3f56e7c2d0833ee7956cb7d313084691643ac"
MLDSA1_SEED = "7db7d85d62ef7ba64259174ee791626db05d53de7aaed04e4a462a6a0950d0a6"

# What Varnir's OWN older scheme gives for the same phrase (HKDF-SHA256, info
# "varnir/pq-keygen/v1:<type>"). Here only so the tests can assert this port
# does NOT produce it - that scheme belongs to identities created in the
# browser wallet, and minting more of them from Python is the mistake this
# guards against.
LEGACY_FALCON1_SEED = "1cce371dc2a36bfb57168b084699a4b8656f004951f19b82ff104f5c2fd51bf31a8d4dea2787641c6cfa901eead79945"
LEGACY_MLDSA1_SEED = "bd49c16faf003a9bee0b9f7c4dba699f6d95b2d5705c08952d097a5dfee8ccc0"

# secp256k1 for M1, from Activeledger's GO SDK (eckeys.FromPhrase, v2.3.0) -
# the BIP-32 MASTER key, HMAC-SHA512("Bitcoin seed", bip39_seed)[0..32]. Not
# taken from another port of ours.
SECP1_PRIVATE = "0x1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67"
SECP1_PUBLIC = "0x03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494"
SECP1_IDENTITY = "e2fdb1930d5d880ba71c26049004762ea4e49856b2e43e50ebb9b4b49640098f"

# The BIP-44 child at m/44'/1'/0'/0/0 - Varnir's own scheme until it was
# deleted. Here only so the test below can assert this port does NOT derive it.
LEGACY_SECP1_PRIVATE = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc"


def test_falcon_seed_matches_the_typescript_reference():
    assert derive_seed_from_phrase(M1, "falcon-512").hex() == FALCON1_SEED


def test_mldsa_seed_matches_the_typescript_reference():
    assert derive_seed_from_phrase(M1, "ml-dsa-65").hex() == MLDSA1_SEED


def test_it_does_not_produce_the_legacy_varnir_seed():
    assert derive_seed_from_phrase(M1, "falcon-512").hex() != LEGACY_FALCON1_SEED
    assert derive_seed_from_phrase(M1, "ml-dsa-65").hex() != LEGACY_MLDSA1_SEED


def test_falcon_is_the_default():
    assert derive_seed_from_phrase(M1) == derive_seed_from_phrase(M1, "falcon-512")


def test_seed_lengths_are_per_scheme():
    # 48 for Falcon-512, 32 for ML-DSA-65. A single length would be wrong for
    # one of them, and `from_seed` refuses a wrong-length seed rather than
    # padding it.
    assert len(derive_seed_from_phrase(M1, "falcon-512")) == SEED_SIZES["falcon-512"] == 48
    assert len(derive_seed_from_phrase(M1, "ml-dsa-65")) == SEED_SIZES["ml-dsa-65"] == 32


def test_derivation_is_deterministic():
    assert derive_seed_from_phrase(M1) == derive_seed_from_phrase(M1)


def test_one_phrase_gives_a_different_seed_per_scheme():
    # The domain separation carried by the type in the HKDF info string.
    assert derive_seed_from_phrase(M1, "falcon-512")[:32] != derive_seed_from_phrase(M1, "ml-dsa-65")


def test_a_different_phrase_gives_a_different_seed():
    assert derive_seed_from_phrase(M1) != derive_seed_from_phrase(M2)


def test_an_invalid_phrase_is_refused():
    # Upstream validates wordlist AND checksum. A typo must not land quietly on
    # a different valid seed.
    with pytest.raises(Exception):
        derive_seed_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
        )


def test_secp256k1_has_no_algorithm_seed_to_hand_back():
    # Not a refusal to derive it - derive_key_pair_from_phrase does that. The
    # bytes ARE the scalar for secp256k1, so there is no intermediate artifact
    # this function could return, and it says so rather than inventing one.
    with pytest.raises(ValueError, match="derive_key_pair_from_phrase"):
        derive_seed_from_phrase(M1, "secp256k1")


def test_key_pair_derivation_explains_the_liboqs_limit():
    # Present-and-raising rather than absent, so code ported from the .NET or
    # Kotlin SDK fails at the call with the reason. UNRELATED to the secp256k1
    # scheme change: liboqs still has no derandomised signature keygen.
    with pytest.raises(NotImplementedError) as excinfo:
        derive_key_pair_from_phrase(M1)
    message = str(excinfo.value)
    assert "liboqs" in message
    # It must point at the way forward, not just the wall.
    assert "derive_seed_from_phrase" in message

    with pytest.raises(NotImplementedError):
        derive_key_pair_from_phrase(M1, "ml-dsa-65")


def test_secp256k1_reproduces_the_go_sdk_key():
    # Activeledger's Go SDK, eckeys.FromPhrase(M1, "", true) on v2.3.0. A
    # cross-language value on purpose: a port checked only against itself
    # would have kept agreeing with the BIP-44 child this used to derive.
    pair = derive_key_pair_from_phrase(M1, "secp256k1")

    assert pair.private_key == SECP1_PRIVATE
    assert pair.public_key == SECP1_PUBLIC
    assert compute_identity(pair.public_key) == SECP1_IDENTITY
    assert pair.key_type == "secp256k1"
    assert not pair.is_post_quantum


def test_secp256k1_is_no_longer_the_bip44_child():
    # What this port would have had to derive under the old Varnir scheme
    # (m/44'/1'/0'/0/0). Pinned so a revert is a failing test, not a silent
    # change of identity.
    pair = derive_key_pair_from_phrase(M1, "secp256k1")
    assert pair.private_key != LEGACY_SECP1_PRIVATE


def test_secp256k1_recovery_is_deterministic_and_phrase_specific():
    assert (
        derive_key_pair_from_phrase(M1, "secp256k1").private_key
        == derive_key_pair_from_phrase(M1, "secp256k1").private_key
    )
    assert (
        derive_key_pair_from_phrase(M1, "secp256k1").private_key
        != derive_key_pair_from_phrase(M2, "secp256k1").private_key
    )


def test_an_invalid_secp256k1_phrase_is_refused():
    # Upstream validates wordlist AND checksum on this path too, so a typo
    # cannot land quietly on a different valid key.
    with pytest.raises(Exception):
        derive_key_pair_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon",
            "secp256k1",
        )


def test_a_recovered_secp256k1_key_signs():
    # A correct key in an encoding the rest of the SDK rejects would be
    # useless, so the round trip goes through this SDK's own signer.
    from varnir.signing import sign_payload, verify_payload

    pair = derive_key_pair_from_phrase(M1, "secp256k1")
    signature = sign_payload("recovered", pair.private_key)
    assert verify_payload("recovered", signature, pair.public_key)
