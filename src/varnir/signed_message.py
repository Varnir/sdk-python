"""Signed messages: a person signs a short text with one of their identity's
keys, off-ledger, to prove they hold it.

Ported from the TypeScript SDK's ``src/signed-message.ts``. Modelled on
EIP-191's ``personal_sign`` (``"\\x19Ethereum Signed Message:\\n" + length +
message``) with Varnir's name in the prefix. The prefix is the point: nothing a
wallet signs as a message can ever also parse as a ledger transaction (JSON,
always starting with ``{``) or as an API request (``<routeTag>\\n...``, starting
with an HTTP verb), so a signature collected here cannot be replayed as either.

The length is the message's UTF-8 BYTE length, as EIP-191's is. Signing goes
through :func:`varnir.signing.sign_payload`, so every key type an identity can
hold signs here; verify with the key as the signer's wallet reports it.

Varnir implements no cryptography here: the signature is Activeledger's.
"""

from __future__ import annotations

from typing import Any, Optional

from .errors import VarnirError, VarnirErrorCode
from .signing import sign_payload, verify_payload

__all__ = [
    "SIGNED_MESSAGE_PREFIX",
    "MAX_SIGNED_MESSAGE_BYTES",
    "signed_message_text",
    "signed_message_problem",
    "sign_message",
    "verify_message",
]

SIGNED_MESSAGE_PREFIX = "\x19Varnir Signed Message:\n"

#: A message is something a person reads before signing; this keeps it readable, and bounded.
MAX_SIGNED_MESSAGE_BYTES = 2048


def _utf8_length(value: str) -> int:
    return len(value.encode("utf-8"))


def signed_message_text(message: str) -> str:
    """The exact text a signed message's signature covers."""
    return f"{SIGNED_MESSAGE_PREFIX}{_utf8_length(message)}{message}"


def signed_message_problem(message: Any) -> Optional[str]:
    """Why a message can't be signed, or ``None`` when it can."""
    if not isinstance(message, str) or message.strip() == "":
        return "Enter a message to sign."
    if _utf8_length(message) > MAX_SIGNED_MESSAGE_BYTES:
        return f"A signed message can be at most {MAX_SIGNED_MESSAGE_BYTES} bytes."
    return None


def sign_message(message: str, private_key: str) -> str:
    """Signs ``message`` as a Varnir signed message. Returns the base64 signature.

    Raises :class:`VarnirError` (``VALIDATION``) for a message that is empty or
    longer than :data:`MAX_SIGNED_MESSAGE_BYTES`.
    """
    problem = signed_message_problem(message)
    if problem:
        raise VarnirError(VarnirErrorCode.VALIDATION, problem)
    return sign_payload(signed_message_text(message), private_key)


def verify_message(message: str, signature_base64: str, public_key: str) -> bool:
    """True when ``signature_base64`` is a Varnir signed-message signature over
    ``message`` by ``public_key``. Never raises: anything malformed is ``False``.

    This says the key signed the message, nothing more. Which identity the key
    belongs to is a ledger question (the identity's authorities).
    """
    if (
        signed_message_problem(message)
        or not isinstance(signature_base64, str)
        or not isinstance(public_key, str)
    ):
        return False
    try:
        return bool(
            verify_payload(signed_message_text(message), signature_base64.strip(), public_key.strip())
        )
    except Exception:
        return False
