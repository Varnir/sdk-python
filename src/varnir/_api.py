"""The scanner's signed REST surface.

Ledger reads go to a gateway and fail over across every node; these go to the
scanner API, which is a single origin with nothing to fail over to. So they use
``urllib`` directly rather than pretending a one-element host list is failover.

Two rules carry over from the transaction path, for the same reason:

**The body is signed and sent as the SAME string.** Re-serialising a parsed
object is not guaranteed to round-trip identically - a different key order is a
different signature - so :func:`json_body` builds the string once and that
exact string goes on the wire.

**An unsupplied optional field is ABSENT, never present-and-null.** The
transaction builders follow the same rule, and for the same reason: ``null``
and omitted are different bytes.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from .errors import VarnirError, VarnirErrorCode, classify_rejection_message
from .signing import public_key_for_private_key, sign_payload

__all__ = ["KeyPairHex", "ApiMixin", "api_key_auth_headers", "json_body"]

DEFAULT_TIMEOUT = 15.0


@dataclass(frozen=True)
class KeyPairHex:
    """A key pair, both halves, as this SDK encodes them."""

    private_key: str
    public_key: str

    def __post_init__(self) -> None:
        if not self.private_key or not self.public_key:
            raise ValueError(
                "a key pair needs both halves - a client left holding only one "
                "cannot sign and cannot be repaired"
            )

    def __repr__(self) -> str:  # never print key material
        return "KeyPairHex(<both halves held>)"


def json_body(**fields: Any) -> str:
    """Serialise a request body, dropping any field whose value is ``None``.

    ``separators`` matches ``JSON.stringify``: no spaces. ``ensure_ascii`` is
    False so non-ASCII passes through as raw UTF-8 rather than ``\\uXXXX``
    escapes - the reference client does the same, and the difference is a
    different signature over what should be the same request.
    """
    present = {key: value for key, value in fields.items() if value is not None}
    return json.dumps(present, separators=(",", ":"), ensure_ascii=False)


def api_key_auth_headers(route_tag: str, body: str, signing_key: KeyPairHex) -> dict:
    """The three ``X-Varnir-*`` headers a signed scanner route verifies.

    The signature covers ``"{route_tag}\\n{timestamp}\\n{body}"``, with the
    timestamp in milliseconds since the epoch - part of the signed message, so
    build these per attempt, never once for a retry loop. ``route_tag`` is a
    fixed literal per route (``"GET /api/users/:id/invoices"``), never derived
    from a URL. ``body`` is the exact string that goes on the wire, or ``""``
    for a request without one.
    """
    timestamp = str(int(time.time() * 1000))
    signature = sign_payload(f"{route_tag}\n{timestamp}\n{body}", signing_key.private_key)
    return {
        "X-Varnir-Api-Key": signing_key.public_key,
        "X-Varnir-Timestamp": timestamp,
        "X-Varnir-Signature": signature,
    }


class ApiMixin:
    """REST calls against the scanner, signed and unsigned."""

    #: Set by :meth:`use_api_key`. ``None`` means sign with the identity's own key.
    _api_key: Optional[KeyPairHex] = None

    def use_api_key(self, key_pair: KeyPairHex) -> None:
        """Sign REST calls with an already-attached key instead of the identity's own.

        Attach the key once with :meth:`add_key` as an off-ledger role, keep the
        private half somewhere of your own, and pass both halves back here every
        time you construct a client. Nothing is generated or registered by this
        call; it only chooses which key signs.

        **That cuts both ways.** The attached key is scoped - that is the point
        of it - so every LATER call on this client is scoped too, including ones
        that have nothing to do with why you attached it. A key with only
        ``invoices:create`` then calling :meth:`set_webhook_url` fails with
        "does not have the 'webhooks:manage' permission", even while you are
        still holding the onboarding key that would have been allowed. Call
        :meth:`use_own_key` to switch back.
        """
        if not isinstance(key_pair, KeyPairHex):
            raise TypeError("use_api_key needs a KeyPairHex carrying both halves")
        self._api_key = key_pair

    def use_own_key(self) -> None:
        """Sign REST calls with this identity's own key again."""
        if not getattr(self, "private_key", None):
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                "use_own_key: this client was constructed without the identity's "
                "own key, so there is nothing to switch back to.",
            )
        self._api_key = None

    def _signing_key_for_api(self) -> KeyPairHex:
        if self._api_key is not None:
            return self._api_key

        private = getattr(self, "private_key", None)
        if private:
            return KeyPairHex(private, public_key_for_private_key(private))

        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            "this client has no signing key at all - construct it with "
            "private_key=..., or call use_api_key.",
        )

    def _api_get(self, path: str, *, timeout: float = DEFAULT_TIMEOUT) -> Any:
        """An unsigned read.

        Deliberately no extra request headers: this has to stay a CORS "simple
        request" so a browser sends it without a preflight.
        """
        url = f"{self.config.api_base_url.rstrip('/')}{path}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, f"GET {path} responded {exc.code}."
            ) from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE, f"GET {path} did not answer: {exc}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE,
                f"GET {path} answered with something that is not JSON.",
            ) from exc

    def _api_signed(
        self,
        method: str,
        path: str,
        route_tag: str,
        body: Optional[str] = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Any:
        """A signed call.

        The signature covers ``"{route_tag}\\n{timestamp}\\n{body}"``. These
        routes are scope-gated, so a refusal is CLASSIFIED rather than raised as
        a generic failure: a key lacking a permission must surface as
        :attr:`VarnirErrorCode.SCOPE_DENIED`.
        """
        signing_key = self._signing_key_for_api()
        payload = body or ""

        request = urllib.request.Request(
            f"{self.config.api_base_url.rstrip('/')}{path}",
            data=payload.encode("utf-8") if body is not None else None,
            method=method,
            headers={
                **api_key_auth_headers(route_tag, payload, signing_key),
                **({"content-type": "application/json"} if body is not None else {}),
            },
        )

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                raw = response.read().decode("utf-8")
                try:
                    return json.loads(raw) if raw.strip() else {}
                except json.JSONDecodeError as exc:
                    raise VarnirError(
                        VarnirErrorCode.NODE_UNREACHABLE,
                        f"{route_tag} answered with something that is not JSON.",
                    ) from exc
        except urllib.error.HTTPError as exc:
            message = _error_from(exc) or f"{route_tag} failed (HTTP {exc.code})."
            raise VarnirError(classify_rejection_message(message), message) from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise VarnirError(
                VarnirErrorCode.NODE_UNREACHABLE, f"{route_tag} did not answer: {exc}"
            ) from exc


def _error_from(exc: urllib.error.HTTPError) -> Optional[str]:
    """The server's own error text, which is what carries a scope refusal."""
    try:
        body = json.loads(exc.read().decode("utf-8"))
    except Exception:
        return None
    return body.get("error") if isinstance(body, dict) else None
