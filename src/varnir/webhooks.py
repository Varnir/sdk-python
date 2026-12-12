"""Verifying a Varnir webhook delivery.

For the RECEIVER, which holds only the webhook signing secret
(:meth:`VarnirClient.get_webhook_settings`), not a client or a key. Nothing
here needs a :class:`VarnirClient`. Ported from
the TypeScript SDK's ``src/webhooks.ts``.

The scheme (the sender is the scanner's webhook-security.ts)::

    X-Varnir-Timestamp: <unix seconds>
    X-Varnir-Signature: v1=<lowercase hex HMAC-SHA256>

The HMAC is over the bytes of ``f"{timestamp}."`` followed by the raw body,
keyed with the secret's UTF-8 bytes. Signing the timestamp is what stops
replay: a captured delivery re-sent later has a stale timestamp, and changing
the timestamp breaks the signature. Receivers allow
:data:`WEBHOOK_TOLERANCE_SECONDS` either side of their own clock.

``v1=`` versions the scheme. The pre-timestamp scheme sent a bare hex HMAC of
the body alone; this verifier refuses it rather than accept an unstamped
(replayable) delivery.

HMAC-SHA256 comes from the standard library's :mod:`hmac`; Varnir implements
no cryptography of its own here either.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from typing import Any, Optional, Union

__all__ = [
    "WEBHOOK_TIMESTAMP_HEADER",
    "WEBHOOK_SIGNATURE_HEADER",
    "WEBHOOK_TOLERANCE_SECONDS",
    "verify_webhook_signature",
    "verify_webhook_request",
]

#: The delivery's unix-seconds timestamp header (lowercase; HTTP header names
#: are case-insensitive).
WEBHOOK_TIMESTAMP_HEADER = "x-varnir-timestamp"
#: The delivery's ``v1=<hex>`` signature header (lowercase; HTTP header names
#: are case-insensitive).
WEBHOOK_SIGNATURE_HEADER = "x-varnir-signature"
#: How far, in seconds, a delivery's timestamp may be from the receiver's
#: clock, either way.
WEBHOOK_TOLERANCE_SECONDS = 300

_SIGNATURE_PREFIX = "v1="
#: A hex SHA-256 HMAC is exactly 64 characters. ASCII classes, not ``\\d``/``\\w``,
#: which in Python also match non-ASCII digits.
_SIGNATURE_HEX = re.compile(r"[0-9a-f]{64}")
#: Unix seconds: ASCII digits only - no sign, fraction, exponent or whitespace.
_TIMESTAMP = re.compile(r"[0-9]{1,15}")

Body = Union[str, bytes, bytearray, memoryview]


def verify_webhook_signature(
    secret: str,
    body: Body,
    timestamp: Optional[str],
    signature: Optional[str],
    *,
    tolerance_seconds: int = WEBHOOK_TOLERANCE_SECONDS,
    now: Optional[float] = None,
) -> bool:
    """Whether a webhook delivery really came from Varnir, recently.

    **Verify against the RAW body exactly as received, before parsing JSON** -
    the request's bytes (or their text), not a re-serialised parse, which will
    not match. Reject the delivery - do not process it - when this returns
    False.

    ``timestamp`` and ``signature`` are the ``X-Varnir-Timestamp`` and
    ``X-Varnir-Signature`` header values; ``None`` means missing. ``now`` is
    the receiver's clock in unix SECONDS (default :func:`time.time`),
    injectable for tests.

    Returns False, never raises, for: a missing or empty secret, timestamp or
    signature; a signature without the ``v1=`` prefix; a timestamp that is not
    a whole number of seconds; a timestamp more than ``tolerance_seconds`` in
    the past OR the future (the boundary itself is allowed); and a signature
    that does not match. The comparison is constant-time
    (:func:`hmac.compare_digest`).
    """
    try:
        if not isinstance(secret, str) or not secret:
            return False
        if not isinstance(timestamp, str) or not isinstance(signature, str):
            return False

        stamp = timestamp.strip()
        if not _TIMESTAMP.fullmatch(stamp):
            return False
        now_seconds = int(time.time() if now is None else now)
        if not abs(now_seconds - int(stamp)) <= tolerance_seconds:
            return False

        presented = signature.strip()
        if not presented.startswith(_SIGNATURE_PREFIX):
            return False
        presented_hex = presented[len(_SIGNATURE_PREFIX) :].lower()
        if not _SIGNATURE_HEX.fullmatch(presented_hex):
            return False

        # The message is `{timestamp}.` followed by the body's own bytes. A
        # byte body is appended as-is, never decoded: decoding would rewrite
        # bytes that are not valid UTF-8 and the HMAC would stop matching.
        if isinstance(body, str):
            body_bytes = body.encode("utf-8")
        elif isinstance(body, (bytes, bytearray, memoryview)):
            body_bytes = bytes(body)
        else:
            return False
        message = f"{stamp}.".encode("utf-8") + body_bytes

        expected_hex = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_hex, presented_hex)
    except Exception:
        return False


def verify_webhook_request(
    secret: str,
    raw_body: Body,
    headers: Any,
    *,
    tolerance_seconds: int = WEBHOOK_TOLERANCE_SECONDS,
    now: Optional[float] = None,
) -> bool:
    """:func:`verify_webhook_signature`, reading ``X-Varnir-Timestamp`` and
    ``X-Varnir-Signature`` out of the request's headers case-insensitively.

    ``headers`` is anything with ``items()`` yielding ``(name, value)``: a
    plain ``dict`` (a value may also be a one-element list), Flask/Werkzeug's
    ``request.headers``, Starlette/FastAPI's ``request.headers``, Django's
    ``request.headers``, or :class:`http.client.HTTPMessage` /
    :class:`email.message.Message`. A header that arrives more than once is
    treated as missing.

    Same rules otherwise: pass the RAW body exactly as received (Flask
    ``request.get_data()``, Starlette ``await request.body()``, Django
    ``request.body``), before parsing JSON, and reject the delivery on False.
    """
    try:
        return verify_webhook_signature(
            secret,
            raw_body,
            _header_value(headers, WEBHOOK_TIMESTAMP_HEADER),
            _header_value(headers, WEBHOOK_SIGNATURE_HEADER),
            tolerance_seconds=tolerance_seconds,
            now=now,
        )
    except Exception:
        return False


def _header_value(headers: Any, name: str) -> Optional[str]:
    """One header's value, looked up case-insensitively; ``None`` when absent
    or sent more than once."""
    if headers is None:
        return None
    found = []
    for key, value in headers.items():
        if isinstance(key, bytes):
            key = key.decode("latin-1")
        if not isinstance(key, str) or key.lower() != name:
            continue
        if isinstance(value, (list, tuple)):
            found.extend(value)
        else:
            found.append(value)
    if len(found) != 1:
        return None
    value = found[0]
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    return value if isinstance(value, str) else None
