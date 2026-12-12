"""Recovering a Varnir identity from its 12-word BIP-39 phrase.

**Upstream's derivation, and nothing of ours.** Every key type goes through
Activeledger's own - whatever Activeledger's is for that type, which is not one
scheme. Upstream's ``recovery.to_seed`` validates the phrase and produces the
64-byte BIP-39 master seed; ``recovery.derive_seed`` turns that into the
post-quantum algorithm seed with ``HKDF-SHA512`` and the info string
``activeledger-seed-v1:<type>``. secp256k1 does NOT go through that - see
below. This module chains upstream's calls and adds no key derivation of its
own.

It used to. An earlier version carried Varnir's own ``HKDF-SHA256`` step
(info ``varnir/pq-keygen/v1:<type>``) so that a phrase here matched the
browser wallet's older scheme - three copies of one derivation across three
ports, for identities that only the browser wallet ever created. The ports
speak the shared scheme only now.

.. warning::

   **THE COST, and it is not recoverable.** The same twelve words produce a
   DIFFERENT identity under each scheme, and nothing raises. A Varnir
   identity created by the browser wallet before the switch cannot be
   recovered here - you would simply hold a key for an account nobody owns.
   The tests assert this module does not reproduce the legacy seed, so the
   divergence is pinned rather than remembered.

**secp256k1 phrases work**, and they are the one thing here that hands back a
key pair rather than a seed. Upstream's ``Secp256k1KeyPair.from_phrase`` does
the whole job: the BIP-39 seed, then ``HMAC-SHA512("Bitcoin seed", S)[0..32]``
as the scalar - the ordinary BIP-32 **master** key.

**It is not on ``activeledger-seed-v1``**, and looking for the HKDF step will
waste your afternoon: that info string is the post-quantum construction only.
secp256k1 phrases predate the post-quantum ones, so upstream kept the
derivation those phrases already had rather than break every key in the field.

This used to raise, and the reason was real at the time: Varnir took the BIP-44
child at ``m/44'/1'/0'/0/0`` instead, so upstream's call was a trap rather than
the obvious substitute. That child step has been deleted from ``@varnir/signing``
- one scheme, every port - and the refusal went with it. The cost of dropping it
is the same cost stated above: a secp256k1 phrase issued before the change opens
a DIFFERENT identity now.

.. rubric:: Python cannot finish the job for POST-QUANTUM, and that is not our bug

``KeyPair.from_seed`` raises ``NotImplementedError`` for post-quantum types
because **liboqs exposes no derandomised signature keygen**: ``OQS_SIG_keypair``
takes no seed and there is no ``OQS_SIG_keypair_derand`` (``_keypair_derand``
exists for KEMs only). There is nothing for the binding to wrap, so this is not
something either SDK can work around without moving off liboqs.

So this module gives you :func:`derive_seed_from_phrase`, which hands back the
algorithm seed. That seed is portable: the .NET, Kotlin/JVM, TypeScript, Go,
PHP and Rust SDKs all accept it and produce the same Varnir identity.
:func:`derive_key_pair_from_phrase` raises for the post-quantum types rather
than being absent, so code ported from another SDK finds out at the call site
rather than from a signature the ledger rejects. For ``secp256k1`` it returns
the key pair; that path needs no seeded keygen.

Post-quantum identities otherwise work fully in Python - generate, sign, verify,
export. It is only *seeded* generation that is missing.
"""

from __future__ import annotations

from .keys import KeyType, VarnirKey

FALCON_512 = KeyType.FALCON_512
ML_DSA_65 = KeyType.ML_DSA_65
SECP256K1 = KeyType.SECP256K1

__all__ = ["derive_seed_from_phrase", "derive_key_pair_from_phrase", "SEED_SIZES"]

#: Algorithm seed length per scheme. Upstream's ``seed_size`` is the
#: authority; these are here so a caller can size a buffer without importing
#: the SDK, and the tests assert they still agree.
SEED_SIZES = {FALCON_512: 48, ML_DSA_65: 32}

#: Our wire strings against upstream's enum member names. Mapped explicitly
#: rather than derived from the string: a derivation that silently missed
#: would fall through to the wrong scheme rather than failing.
_AL_KEY_TYPES = {FALCON_512: "FALCON_512", ML_DSA_65: "ML_DSA_65"}


def derive_seed_from_phrase(phrase: str, key_type: str = FALCON_512) -> bytes:
    """The Varnir *algorithm seed* a recovery phrase derives, for `key_type`.

    Steps 1 and 2 of the derivation. The result is what the .NET, Kotlin/JVM and
    TypeScript SDKs pass to ``from_seed`` to obtain the key pair, so a Python
    process can recover the seed for an identity even though it cannot build the
    key pair itself.

    :raises ValueError: if `key_type` is classical. secp256k1 has no separate
        algorithm-seed step to return - its seed IS the private scalar - so it
        is derived whole by :func:`derive_key_pair_from_phrase` instead.
    :raises Exception: if the phrase fails wordlist or checksum validation,
        which is upstream's check, not ours.
    """
    if key_type == SECP256K1:
        raise ValueError(
            "derive_seed_from_phrase derives post-quantum seeds only "
            "(falcon-512 / ml-dsa-65). secp256k1 has no intermediate algorithm "
            "seed to hand back - the derived bytes ARE the private scalar - so "
            "use derive_key_pair_from_phrase(phrase, 'secp256k1'), which "
            "returns the key pair itself."
        )
    if key_type not in SEED_SIZES:
        raise ValueError(f"unknown key type {key_type!r}")

    from activeledger import recovery as _al_recovery

    # The whole derivation, upstream's: validated BIP-39 (wordlist AND
    # checksum) and the per-scheme seed. No KDF on this side - this module
    # carried a hand-rolled RFC 5869 until the ports moved onto the shared
    # scheme, which was the third copy of one derivation across three
    # languages.
    key_type_enum = getattr(_al_recovery.KeyType, _AL_KEY_TYPES[key_type])
    bip39_seed = _al_recovery.to_seed(phrase, "")
    return _al_recovery.derive_seed(key_type_enum, bip39_seed)


def derive_key_pair_from_phrase(phrase: str, key_type: str = FALCON_512) -> VarnirKey:
    """The key pair a Varnir recovery phrase derives.

    **secp256k1 only.** It is upstream's ``Secp256k1KeyPair.from_phrase`` - the
    BIP-32 master key, which is what every Activeledger SDK derives and, since
    the child step was dropped from ``@varnir/signing``, what Varnir derives
    too. Returned in this SDK's own encoding: ``0x``-prefixed hex, both halves.

    The post-quantum types raise instead, and that limit is unrelated and
    unchanged: liboqs has no derandomised signature keygen, so there is no
    seeded generation for Python to call. Raising rather than being absent so
    that code ported from the .NET or Kotlin SDK fails at the call with an
    explanation. Use :func:`derive_seed_from_phrase` and pass the seed to an
    SDK that can consume it.

    :raises Exception: if the phrase fails wordlist or checksum validation,
        which is upstream's check, not ours.
    :raises NotImplementedError: for falcon-512 and ml-dsa-65.
    """
    if key_type == SECP256K1:
        from activeledger.ec import Secp256k1KeyPair

        # The whole derivation, upstream's - the same call the PHP, Go, Rust,
        # Kotlin and .NET ports make, and byte-for-byte the key @varnir/signing
        # now produces. Compressed, because the uncompressed form of the same
        # key hashes to a DIFFERENT identity id.
        pair = Secp256k1KeyPair.from_phrase(phrase, "", True)
        return VarnirKey(
            key_type=SECP256K1,
            public_key=pair.public_key,
            private_key=pair.private_key,
        )

    raise NotImplementedError(
        "Python cannot build a post-quantum key pair from a seed: liboqs "
        "exposes no derandomised signature keygen (OQS_SIG_keypair takes no "
        "seed, and OQS_SIG_keypair_derand does not exist - _keypair_derand is "
        "KEM-only). This is a liboqs limitation, not a gap in this SDK, and "
        "lifting it means moving off liboqs. "
        "Use derive_seed_from_phrase(phrase, key_type) to obtain the algorithm "
        "seed - it is portable, and the .NET, Kotlin/JVM and TypeScript SDKs "
        "will turn it into the same Varnir identity. Generating, signing and "
        "verifying post-quantum keys all work here; only seeded generation "
        "does not."
    )
