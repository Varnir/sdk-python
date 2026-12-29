"""Signing: one entry point, two primitives.

See https://docs.varnir.site/sdk/core-contract section 2.

A key announces its own primitive through its tag (see :mod:`varnir.keys`), so
callers sign without choosing an algorithm - which is what lets an identity be
post-quantum or classical without any calling code knowing.

**No signing is implemented here.** Both halves delegate to Activeledger's own
SDK - post-quantum to ``activeledger.KeyPair``, classical to
``activeledger.ec.Secp256k1KeyPair`` - and both are conformance-tested upstream
against the twelve published cross-language vectors. Delegating means there is
ONE byte-exact signer in this system rather than two that can drift apart.

That was not always true of the classical half. Upstream shipped secp256k1 with
a random ``k`` and no low-S normalisation, which this package could not have
used; it now does RFC 6979 and normalises, and our own golden vectors are the
gate that says so. **If those vectors ever stop matching, this delegation is
what broke** - not the transaction builders.

**What is still ours:** deriving a public key from a private one. Upstream's
``from_keys`` requires both halves and offers no derivation, so that stays on
``ecdsa`` here. It has none of the signing path's correctness hazards - no
nonce, no malleability, no encoding choice - which is why it was the part we
kept. It is not free of timing hazards: ``ecdsa`` is not constant-time, and
PYSEC-2026-1325 (timing leakage, no fix planned upstream, which treats side
channels as out of scope) covers key generation as well as signing. Each
classical signature runs this derivation once, so a process that signs or
derives where an attacker can time many operations is exposed. The signature
itself is upstream's, on ``cryptography`` (OpenSSL) since 1.6.0, and
post-quantum keys do not go through ``ecdsa``.

``ecdsa`` rather than ``coincurve`` deliberately: it is pure Python with no
native build, and coincurve is libsecp256k1, which REJECTS the high-S
signatures the ledger produces freely.

**The message is the canonical JSON bytes, and nothing else.** No hash prefix,
no length prefix, no domain separator. A signature over bytes that differ by
one escape is simply invalid, and the ledger reports that as 1220 "Signature
Incorrect" - which says nothing about serialisation, and sends you looking in
the wrong place. Canonical JSON therefore comes from
``activeledger.canonical``, not from ``json.dumps``.
"""

from __future__ import annotations

import base64
from typing import Optional

from .keys import KeyType, VarnirKey, key_type_of

__all__ = ["sign_payload", "verify_payload", "public_key_for_private_key"]


def _strip_hex(value: str) -> str:
    return value[2:] if value.startswith("0x") or value.startswith("0X") else value


def _prefixed(key: str) -> str:
    """The ``0x``-prefixed hex upstream requires.

    Upstream refuses a bare hex key, and says why: the prefix is part of what
    the ledger stores rather than decoration, and hex without it can decode as
    base64 into plausible bytes of the wrong length. This package has always
    accepted either spelling from a caller, so the normalisation happens here
    instead of becoming a breaking change.
    """
    return key if key.startswith("0x") or key.startswith("0X") else "0x" + key


def _classical_pair(public_key: str, private_key: Optional[str] = None):
    """Upstream's secp256k1 key pair. Imported lazily, like the PQ one.

    ``activeledger.ec`` needs the ``cryptography`` package, which arrives with
    upstream's own ``[ec]`` extra. Importing this module must not require it.
    """
    from activeledger.ec import Secp256k1KeyPair

    if private_key is None:
        return Secp256k1KeyPair.from_public_key(_prefixed(public_key))
    # from_keys takes BOTH halves - upstream cannot derive one from the other -
    # so the public key is computed first by the caller.
    return Secp256k1KeyPair.from_keys(_prefixed(public_key), _prefixed(private_key))


def _classical_sign(message: str, private_key_hex: str) -> str:
    """SHA-256 -> ECDSA secp256k1 (RFC 6979) -> low-S -> DER -> base64.

    Two properties of upstream's implementation are what make this usable at
    all, and both were absent from its first secp256k1 release:

    **RFC 6979 deterministic k.** The same (message, key) pair reproduces the
    same signature, which is what allows byte-for-byte differential testing
    against the TypeScript client. A random-k signer still produces VALID
    signatures but cannot be compared to a golden vector - so the defect below
    would be undetectable.

    **Low-S normalisation.** For any valid ``(r, s)``, ``(r, n - s)`` is an
    equally valid signature over the same message - ECDSA's malleability.
    ``@noble/curves``, which the TypeScript client signs with, always returns
    the LOWER of the two; OpenSSL returns whichever the maths
    produced, and anything verifying with noble's defaults rejects the high
    form. Roughly half of all signatures already agree without it, so an
    implementation missing it **works most of the time**.
    """
    pair = _classical_pair(public_key_for_private_key(private_key_hex), private_key_hex)
    return base64.b64encode(pair.sign(message.encode("utf-8"))).decode("ascii")


def _classical_verify(message: str, signature_b64: str, public_key_hex: str) -> bool:
    """Whether the signature holds. **Permissive about s, deliberately.**

    The ledger verifies through OpenSSL and accepts either form, and it
    PRODUCES high-S signatures freely - so rejecting them here would refuse
    signatures the chain itself honours. Upstream's verification is permissive
    for the same reason. This project made the opposite mistake once, in
    ``chain-client``'s ``manual-sign.ts``, where it presented as intermittent
    auth failure rather than as a signature-format problem.
    """
    try:
        return _classical_pair(public_key_hex).verify(
            message.encode("utf-8"), base64.b64decode(signature_b64)
        )
    except Exception:
        # A malformed signature is "not a valid signature", not an exception to
        # propagate - a caller asked a yes/no question.
        return False


def _post_quantum_keypair(key: VarnirKey):
    """The upstream KeyPair for a tagged key. Imported lazily.

    Lazy because ``activeledger.KeyPair`` needs liboqs, which is an opt-in
    extra. Importing this module must not require it - a classical-only caller
    should never be asked to build liboqs from source.
    """
    from activeledger import KeyPair, KeyType as ALKeyType  # noqa: N811

    secret = key.private_key[len(key.key_type) + 1 :].split(":")[0] if key.private_key else None
    public = key.public_key[len(key.key_type) + 1 :]
    al_type = ALKeyType(key.key_type)
    if secret:
        return KeyPair.from_keys(al_type, public, secret)
    return KeyPair.from_public(al_type, public)


def sign_payload(message: str, private_key: str) -> str:
    """Sign the canonical JSON ``message``, returning base64.

    ``message`` must already be the exact serialised bytes that will be sent -
    re-serialising a parsed object is not guaranteed to reproduce them, and the
    bytes ARE the signed message.
    """
    tag = key_type_of(private_key)
    if tag == KeyType.SECP256K1:
        return _classical_sign(message, private_key)

    key = VarnirKey.from_private(private_key)
    pair = _post_quantum_keypair(key)
    return base64.b64encode(pair.sign(message.encode("utf-8"))).decode("ascii")


def verify_payload(message: str, signature_b64: str, public_key: str) -> bool:
    """Whether ``signature_b64`` is a valid signature over ``message``."""
    tag = key_type_of(public_key)
    if tag == KeyType.SECP256K1:
        return _classical_verify(message, signature_b64, public_key)

    from activeledger import KeyPair, KeyType as ALKeyType  # noqa: N811

    try:
        pair = KeyPair.from_public(ALKeyType(tag), public_key[len(tag) + 1 :])
        return pair.verify(message.encode("utf-8"), base64.b64decode(signature_b64))
    except Exception:
        return False


def public_key_for_private_key(private_key: str) -> str:
    """The public half of a private key, in the form Varnir passes around.

    Classical keys are derived on the curve, **compressed** (33 bytes) - the
    uncompressed form is not supported anywhere in this system. A post-quantum
    private key already carries its public half, which is exactly why it is
    encoded with both: re-deriving a Falcon public key is not cheap.
    """
    tag = key_type_of(private_key)
    if tag != KeyType.SECP256K1:
        return VarnirKey.from_private(private_key).public_key

    import ecdsa

    key = ecdsa.SigningKey.from_string(
        bytes.fromhex(_strip_hex(private_key)), curve=ecdsa.SECP256k1
    )
    return "0x" + key.get_verifying_key().to_string("compressed").hex()
