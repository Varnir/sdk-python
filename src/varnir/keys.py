"""Key handling, bridged onto Activeledger's ``Signer`` protocol.

**This module deliberately implements no cryptography.** Post-quantum signing
comes from ``activeledger.KeyPair``; the classical half is delegated to a
secp256k1 library. What lives here is only the Varnir-specific part: how a key
is *encoded* as a string, and which primitive that encoding selects.

Key strings, from the TypeScript SDK's ``src/pq-keys.ts``:

* classical - ``'0x'``-prefixed hex, and the default when nothing else matches
* post-quantum - ``'<type>:<base64 secretKey>:<base64 publicKey>'``, e.g.
  ``'falcon-512:AAAA...:BBBB...'``

The tag prefix is load-bearing: it is how a key announces its own primitive, so
a key can be stored and passed around as one opaque string without a second
field saying what it is. An untagged key is secp256k1 by definition, which is
what keeps every pre-existing ``'0x'`` key working unchanged.

**Base64 is case-sensitive, and the two halves are NOT interchangeable.**
Comparing a public key by case-folding, or comparing the tagged form against
the untagged form the ledger stores, is a mistake this project has made four
times in four different files. :func:`same_public_key` exists so it is made
once more, here, and then never again.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

__all__ = [
    "KeyType",
    "generate_key",
    "POST_QUANTUM_KEY_TYPES",
    "key_type_of",
    "on_wire_public_key",
    "same_public_key",
    "compute_identity",
    "IDENTITY_STREAM_NAME",
    "VarnirKey",
]

#: The tagged post-quantum types, in the order a key string is tested against.
POST_QUANTUM_KEY_TYPES = ("falcon-512", "ml-dsa-65")


class KeyType(str):
    """A key's primitive, as it appears in the tag. ``str`` for easy comparison."""

    SECP256K1 = "secp256k1"
    FALCON_512 = "falcon-512"
    ML_DSA_65 = "ml-dsa-65"


def key_type_of(key: str) -> str:
    """Which primitive a key string selects.

    Works on either half - a private or a public key - because both carry the
    same tag. Anything untagged is ``secp256k1``, which is what keeps a
    pre-existing ``'0x'`` hex key resolving correctly.
    """
    for candidate in POST_QUANTUM_KEY_TYPES:
        if key.startswith(f"{candidate}:"):
            return candidate
    return KeyType.SECP256K1


def on_wire_public_key(public_key: str) -> str:
    """The form the LEDGER stores, which is not always the form you hold.

    A post-quantum public key is handled tagged (``'falcon-512:AAAA...'``) so a
    single string says what it is, but the ledger's ``meta.authorities[]``
    stores the bare base64. Comparing one against the other finds nothing, and
    "this key is not an authority" is a confusing way to be told you compared
    the wrong representations.
    """
    tag = key_type_of(public_key)
    if tag == KeyType.SECP256K1:
        return public_key
    return public_key[len(tag) + 1 :]


def same_public_key(a: Optional[str], b: Optional[str]) -> bool:
    """Whether two public keys are the same key, across representations.

    Exact match first, then a tolerance for hex case and a ``'0x'`` prefix -
    and **never** a case-fold of base64, because base64 is case-sensitive and
    two different post-quantum keys can differ only in case.
    """
    if not a or not b:
        return False
    if a == b:
        return True

    left, right = on_wire_public_key(a), on_wire_public_key(b)
    if left == right:
        return True

    # Hex-only tolerance. If either side is post-quantum, stop here: the
    # comparison below would be a case-fold of base64.
    if key_type_of(a) != KeyType.SECP256K1 or key_type_of(b) != KeyType.SECP256K1:
        return False

    def _hex(value: str) -> str:
        v = value[2:] if value.startswith("0x") or value.startswith("0X") else value
        return v.lower()

    return _hex(left) == _hex(right)


#: Appended to the public key before hashing. It is the stream LABEL the
#: onboarding transaction uses, and it is part of the preimage - hashing the
#: bare key gives a different, wrong id.
IDENTITY_STREAM_NAME = "identity"


def compute_identity(public_key: str) -> str:
    """The identity stream id derived from a public key.

    An identity's id IS ``sha256(onWirePublicKey + "identity")`` - which is why
    a caller can prove ownership by signing with that key alone, with no
    lookup, and why onboarding is idempotent: the id is computable before any
    transaction exists.

    Two details that are easy to get wrong and silently produce a valid-looking
    id for an identity that does not exist:

    * the ON-WIRE public key is hashed, not the tagged form a caller holds
    * ``"identity"`` is part of the preimage
    """
    wire = on_wire_public_key(public_key)
    return hashlib.sha256((wire + IDENTITY_STREAM_NAME).encode("utf-8")).hexdigest()


def generate_key(key_type: str = KeyType.FALCON_512) -> "VarnirKey":
    """Generate a fresh key pair, using the platform's secure random source.

    Defaults to **Falcon-512**, matching what the ledger onboards new
    identities with. Pass :attr:`KeyType.SECP256K1` for a classical key -
    smaller and hardware-wallet compatible, but not what an identity created
    today uses.

    The returned strings are this SDK's own encoding, which is what every other
    function here takes: ``'0x'``-hex for classical, and
    ``'<type>:<secret>:<public>'`` for post-quantum so a single string says
    what it is. Upstream returns the halves untagged; the tagging happens here.

    **This is not a recovery phrase.** A key generated here exists only in the
    value returned - there is no phrase that reproduces it, and losing it loses
    the identity. No Varnir SDK mints a phrase; to recover from twelve words
    you already hold, see :mod:`varnir.recovery`.
    """
    if key_type == KeyType.SECP256K1:
        from activeledger.ec import Secp256k1KeyPair

        pair = Secp256k1KeyPair.generate()
        return VarnirKey(
            key_type=KeyType.SECP256K1,
            public_key=pair.public_key,
            private_key=pair.private_key,
        )

    if key_type not in POST_QUANTUM_KEY_TYPES:
        raise ValueError(
            f"unknown key type {key_type!r} - known: "
            f"{', '.join((KeyType.SECP256K1, *POST_QUANTUM_KEY_TYPES))}"
        )

    # Lazily imported: the post-quantum half needs liboqs, which is an opt-in
    # extra. A classical-only caller must never be asked to build it.
    from activeledger import KeyPair, KeyType as ALKeyType  # noqa: N811

    pair = KeyPair.generate(ALKeyType(key_type))
    return VarnirKey(
        key_type=key_type,
        public_key=f"{key_type}:{pair.public_key}",
        private_key=f"{key_type}:{pair.private_key_b64}:{pair.public_key}",
    )


@dataclass(frozen=True)
class VarnirKey:
    """A key pair as Varnir encodes it."""

    key_type: str
    public_key: str
    private_key: Optional[str] = None

    @property
    def is_post_quantum(self) -> bool:
        return self.key_type in POST_QUANTUM_KEY_TYPES

    @classmethod
    def from_private(cls, private_key: str) -> "VarnirKey":
        """Read a key pair out of a private key string.

        A post-quantum private key carries BOTH halves
        (``'<type>:<secret>:<public>'``) precisely so this is possible without
        re-deriving a public key, which for Falcon is not a cheap operation.
        """
        tag = key_type_of(private_key)
        if tag == KeyType.SECP256K1:
            # The public half needs the curve, which lives in the signer.
            return cls(key_type=tag, public_key="", private_key=private_key)

        parts = private_key[len(tag) + 1 :].split(":")
        if len(parts) < 2 or not parts[0] or not parts[1]:
            raise ValueError(
                f"A {tag} private key must be encoded "
                f"'{tag}:<base64 secretKey>:<base64 publicKey>'. Got a value "
                f"that does not carry both halves - it may be a public key, or "
                f"a key from an older encoding."
            )
        return cls(key_type=tag, public_key=f"{tag}:{parts[1]}", private_key=private_key)

    def __repr__(self) -> str:  # never print key material
        held = "with private half" if self.private_key else "public only"
        return f"VarnirKey({self.key_type}, {held})"
