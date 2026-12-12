"""Wallet check ("Check this wallet"): the flow behind
:meth:`VarnirClient.check_wallet` and its companions, the typed result, the
typed errors, and strict parsing of every answer.

Ported from the TypeScript SDK's ``src/wallet-check.ts``; the wire contract is
documented in https://docs.varnir.site/sdk/wallet-check and the spec is
the check-wallet design. Every request is
signed with the **owner's onboarding key, never an attached API key**, over the
route tag ``"<METHOD> <path with query>"``.

The flow (:func:`run_wallet_check`): validate, quote (owner-signed
``GET /api/check/quote``), ``max_price`` guard, read the chain here from this
host's IP (:mod:`varnir.wallet_check_fetch`; the signed ``/api/check/chain``
proxy when TronGrid rate-limits), a Deep dive quotes again at the size the read
found, ``max_price`` guard, sign and submit the Varnir.Plans ``holdService``
hold with the identity's own key (skipped while the check is free),
``POST /api/check``, the typed result.

The ``ref`` is the idempotency key. The quote issues it; the hold and the run
both carry it. The ledger treats the same hold for the same ref as a no-op, and
the backend answers a repeat of a ref with the stored result, never a second
charge. So a call that failed after the quote is retried by passing its ``ref``
back: ``check_wallet(address, ref=err.ref)``.

The score is never computed here. The backend computes it; the SDK checks only
that the answer agrees with itself and carries it.
"""

from __future__ import annotations

import itertools
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .errors import VarnirError, VarnirErrorCode
from .wallet_check_fetch import (
    TRONGRID_BASE,
    CheckCancelledError,
    FetchResponse,
    default_fetch,
    fetch_tron_upload,
    is_multi_key_account,
    is_tron_address,
)

__all__ = [
    "WALLET_CHECK_DISCLAIMER",
    "WalletCheckError",
    "WalletCheckNotEnabledError",
    "InsufficientCreditsError",
    "QuoteExpiredError",
    "HoldRejectedError",
    "PriceTooHighError",
    "UploadRejectedError",
    "RateLimitedError",
    "ChargePendingError",
    "WalletCheckUnavailableError",
    "WalletCheckQuote",
    "WalletCheckResult",
    "WalletCheckSummary",
    "WalletCheckPage",
    "WalletCheckShare",
    "WalletCheckContext",
    "wallet_check_failure",
    "hold_failure",
    "parse_quote",
    "parse_result",
    "parse_page",
    "parse_share",
    "parse_check_ref",
    "wallet_check_size",
    "plans_configured",
]

#: Shown under every score and in every answer, verbatim (spec 12.2).
WALLET_CHECK_DISCLAIMER = (
    "The Safety Score is an internal indicator, not a regulated risk rating or financial advice. "
    "It is worked out automatically from public blockchain data that your device read, and it can be "
    "incomplete or wrong. Check for yourself before you send money."
)

_CHAINS = ("tron", "tron-nile")
_DEPTHS = ("basic", "deep")
_SIZES = ("small", "medium", "large")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
#: The ref format the backend issues (the scanner's check-api/ref.ts).
_REF = re.compile(
    r"c1\.([bd])([sml])([01])([01])\.([0-9a-z]{1,11})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})"
)
_CURSOR = re.compile(r"[0-9]{1,16}\.[0-9a-f]{32}")
_PRICE_KEY = re.compile(r"check\.[a-z0-9.]{1,40}")
_BAND = re.compile(r"[a-z][a-z-]{0,31}")


# -- errors -------------------------------------------------------------------


class WalletCheckError(VarnirError):
    """The base of every wallet-check error. A :class:`VarnirError`, so ``.code``
    branches as usual.

    * ``status`` - the HTTP status, when the backend answered.
    * ``server_code`` - the backend's own ``error`` code (e.g. ``quote_expired``),
      or a client-side one (``malformed_response``, ``ledger``, ``network``).
    * ``ref`` - the idempotency key of the attempt, once a quote was issued.
    * ``retry`` - what to do next: ``"same-ref"`` (retry
      ``check_wallet(..., ref=err.ref)``; never charges twice), ``"new-quote"``
      (start again without a ref; nothing was charged), ``"later"`` (wait, then
      retry) or ``"never"`` (not retryable as is: fund the account, change plan,
      fix the request).
    * ``retry_after_ms`` - how long to wait, when the backend said.
    """

    def __init__(
        self,
        code: VarnirErrorCode,
        message: str,
        *,
        status: Optional[int] = None,
        server_code: Optional[str] = None,
        ref: Optional[str] = None,
        retry: Optional[str] = None,
        retry_after_ms: Optional[int] = None,
    ) -> None:
        super().__init__(code, message)
        self.status = status
        self.server_code = server_code
        self.ref = ref
        self.retry = retry or "never"
        self.retry_after_ms = retry_after_ms
        # Retryable here means "retry with the same ref (or after the wait)": the
        # ref makes the resend safe. VarnirError's own rule (NODE_UNREACHABLE
        # only) is about resending signed bytes, which this is not.
        self.retryable = self.retry in ("same-ref", "later")


class WalletCheckNotEnabledError(WalletCheckError):
    """Checks are off: paused, not on this network, not on this plan, or no Plans
    ids configured."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(VarnirErrorCode.CHECK_NOT_ENABLED, message, **details)


class InsufficientCreditsError(WalletCheckError):
    """The credit balance can't cover the hold. Nothing was charged."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.INSUFFICIENT_CREDITS, message, **{"retry": "never", **details}
        )


class QuoteExpiredError(WalletCheckError):
    """The quote (its ref or its hold) is past its window, or the price moved.
    Start again without the ref."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.QUOTE_EXPIRED, message, **{"retry": "new-quote", **details}
        )


class HoldRejectedError(WalletCheckError):
    """The hold was refused or doesn't match, or the payment couldn't be taken.
    Nothing was charged."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(VarnirErrorCode.HOLD_REJECTED, message, **details)


class PriceTooHighError(WalletCheckError):
    """The quote is above ``max_price``. Refused before anything was held or
    charged."""

    def __init__(self, price: int, max_price: int, **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.PRICE_TOO_HIGH,
            f"This check costs {price} credits, above your max_price of {max_price}. Nothing was charged.",
            **{"retry": "never", **details},
        )
        self.price = price
        self.max_price = max_price


class UploadRejectedError(WalletCheckError):
    """The backend refused the chain data this host read (schema, size, or it
    didn't match the chain). Nothing was charged. ``reasons`` are the backend's
    validation errors or spot-check reasons, when given."""

    def __init__(self, message: str, *, reasons: Optional[List[str]] = None, **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.UPLOAD_REJECTED, message, **{"retry": "new-quote", **details}
        )
        self.reasons = reasons or []


class RateLimitedError(WalletCheckError):
    """Too many requests (per IP, per identity, daily limit, or TronGrid through
    the proxy)."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(VarnirErrorCode.RATE_LIMITED, message, **details)


class ChargePendingError(WalletCheckError):
    """The report is stored but the charge is still being taken (HTTP 202). The
    report is in ``result``. Retry ``check_wallet(address, ref=err.ref)``: the
    backend retries the capture and answers the same result, never charging
    twice."""

    def __init__(self, result: "WalletCheckResult", **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.CHARGE_PENDING,
            f"The check {result.id} is done, but the charge is still being taken. Retry with the same ref.",
            **{"retry": "same-ref", **details},
        )
        self.id = result.id
        self.result = result


class WalletCheckUnavailableError(WalletCheckError):
    """The service, the ledger or the network failed, or answered something
    malformed. Retry with the same ref."""

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(
            VarnirErrorCode.CHECK_UNAVAILABLE, message, **{"retry": "same-ref", **details}
        )


def _malformed(what: str, ref: Optional[str] = None) -> WalletCheckUnavailableError:
    return WalletCheckUnavailableError(
        f"The server answered {what} in an unexpected shape.",
        server_code="malformed_response",
        ref=ref,
    )


def wallet_check_failure(
    status: int, body: Any, ref: Optional[str] = None, retry_after_ms: Optional[int] = None
) -> VarnirError:
    """The typed error for a backend refusal."""
    b = body if isinstance(body, dict) else {}
    code = b["error"] if isinstance(b.get("error"), str) else "unknown"
    if isinstance(b.get("message"), str):
        message = b["message"]
    elif isinstance(b.get("error"), str):
        message = b["error"]
    else:
        message = f"The check service answered HTTP {status}."
    d: Dict[str, Any] = {"status": status, "server_code": code, "ref": ref}
    if status == 429:
        return RateLimitedError(
            message, **{**d, "retry": "same-ref" if ref else "later", "retry_after_ms": retry_after_ms}
        )
    if code == "paused":
        return WalletCheckNotEnabledError(message, **{**d, "retry": "later"})
    if code in ("not_enabled", "not_allowed", "plan_not_allowed"):
        return WalletCheckNotEnabledError(message, **d)
    if code == "busy":
        return WalletCheckUnavailableError(message, **{**d, "retry": "later"})
    if code in ("quote_expired", "hold_expired", "hold_settled", "ref_used", "bad_ref"):
        return QuoteExpiredError(message, **d)
    if code == "hold_missing":
        return HoldRejectedError(message, **{**d, "retry": "same-ref"})
    if code in ("hold_mismatch", "payment_failed"):
        return HoldRejectedError(message, **{**d, "retry": "new-quote"})
    if code in ("invalid_upload", "data_mismatch", "too_large"):
        listed = b["reasons"] if isinstance(b.get("reasons"), list) else (
            b["errors"] if isinstance(b.get("errors"), list) else []
        )
        return UploadRejectedError(
            message, reasons=[r for r in listed if isinstance(r, str)][:10], **d
        )
    if code == "in_progress":
        return WalletCheckUnavailableError(message, **{**d, "retry": "same-ref"})
    if status == 400 or code == "bad_price":
        return VarnirError(VarnirErrorCode.VALIDATION, message)
    if status == 401:
        return VarnirError(VarnirErrorCode.NOT_OWNER, message)
    if status == 404:
        return VarnirError(VarnirErrorCode.NOT_FOUND, message)
    if status == 409 and code == "not_shareable":
        return VarnirError(VarnirErrorCode.VALIDATION, message)
    return WalletCheckUnavailableError(message, **d)


def hold_failure(error: BaseException, ref: str) -> BaseException:
    """The typed error for a Varnir.Plans ``holdService`` refusal (or a ledger
    outage)."""
    if not isinstance(error, VarnirError):
        return error
    if error.code == VarnirErrorCode.NODE_UNREACHABLE:
        # The hold may or may not have landed; the same ref is a no-op if it did.
        return WalletCheckUnavailableError(error.message, server_code="ledger", ref=ref)
    m = error.message.lower()
    d: Dict[str, Any] = {"server_code": "ledger", "ref": ref}
    if "not enough credits" in m:
        return InsufficientCreditsError(error.message, **d)
    if "is switched off" in m or "is not open to the" in m:
        return WalletCheckNotEnabledError(error.message, **d)
    if "hold request expired" in m or "too far ahead" in m or "do not match the current price" in m:
        return QuoteExpiredError(error.message, **d)
    if "holds may be open at once" in m:
        return RateLimitedError(error.message, **{**d, "retry": "later"})
    return HoldRejectedError(error.message, **{**d, "retry": "new-quote"})


# -- the typed results -----------------------------------------------------------


@dataclass(frozen=True)
class WalletCheckQuote:
    """A price for one check, and the ref to sign into its hold.

    ``price`` is credits; ``cap`` the most one check may cost; ``not_after`` the
    latest ms the hold may be placed; ``free_eligible`` whether this check would
    be free (no hold), ``None`` when unknown; ``free_reason`` why it is not
    (basic-only, plan, locked, used, busy or ip); ``free_next_at`` when
    ``used``, the first ms of next month.
    """

    depth: str
    size: str
    multisig: bool
    premium: bool
    service: str
    #: The Varnir.Plans price keys, in the order the hold signs them.
    price_keys: List[str]
    breakdown: List[Dict[str, Any]]
    price: int
    cap: int
    #: The idempotency key; see ``check_wallet(ref=...)``.
    ref: str
    not_after: int
    hold_ms: int
    free_eligible: Optional[bool]
    free_reason: Optional[str]
    free_next_at: Optional[int]
    disclaimer: str


@dataclass(frozen=True)
class WalletCheckResult:
    """One wallet check's result.

    ``score`` is the Safety Score, 0-100 (``None`` when there is not enough
    history), worked out by the backend. **It is an internal indicator, not a
    regulated risk rating or financial advice**: show ``disclaimer``
    (:data:`WALLET_CHECK_DISCLAIMER`) wherever you show the score. ``report`` is
    the report the backend wrote (spec 12.1), as parsed JSON.
    """

    id: str
    report: Dict[str, Any]
    score: Optional[int]
    band: Optional[str]
    cached: bool
    older: bool
    checked_at: Optional[int]
    depth: str
    requested_depth: str
    price: int
    charged: bool
    free: bool
    charge_pending: bool
    verified: bool
    disclaimer: str
    verification_note: Optional[str] = None
    share: None = None
    #: The ref this check ran under. Absent on ``get_wallet_check``.
    ref: Optional[str] = None
    #: ``get_wallet_check`` only: whether a share link is on.
    shared: Optional[bool] = None


@dataclass(frozen=True)
class WalletCheckSummary:
    id: str
    chain: str
    address: str
    depth: str
    requested_depth: str
    score: Optional[int]
    band: Optional[str]
    credits: int
    free: bool
    cached: bool
    shared: bool
    status: str
    checked_at: Optional[int]
    created_at: int


@dataclass(frozen=True)
class WalletCheckPage:
    items: List[WalletCheckSummary]
    #: Pass to ``list_wallet_checks(cursor=...)`` for the next page; ``None`` on the last.
    next_cursor: Optional[str]


@dataclass(frozen=True)
class WalletCheckShare:
    id: str
    #: Shown once: only its hash is stored. A new share replaces the old link.
    token: str
    url: str
    shared_at: int


# -- strict parsing ----------------------------------------------------------------


def _is_obj(v: Any) -> bool:
    return isinstance(v, dict)


def _is_count(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return 0 <= v <= 2**53 - 1
    return isinstance(v, float) and v.is_integer() and 0 <= v <= 2**53 - 1


def _is_ms(v: Any) -> bool:
    return _is_count(v) and v > 0


def _is_str(v: Any, maximum: int = 2000) -> bool:
    return isinstance(v, str) and len(v) <= maximum


def _is_bool(v: Any) -> bool:
    return isinstance(v, bool)


def _is_score(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    return isinstance(v, (int, float)) and float(v).is_integer() and 0 <= v <= 100


def _is_band(v: Any) -> bool:
    return isinstance(v, str) and _BAND.fullmatch(v) is not None


def _nullable(v: Any, test: Callable[[Any], bool]) -> bool:
    return v is None or test(v)


def _int(v: Any) -> int:
    return int(v)


def parse_check_ref(ref: Any) -> Optional[Dict[str, Any]]:
    """What a backend-issued ref prices, read from its public part
    (``c1.<code>.<notAfter base36>.<nonce>.<mac>``), or ``None``."""
    if not isinstance(ref, str):
        return None
    m = _REF.fullmatch(ref)
    if not m:
        return None
    not_after = int(m.group(5), 36)
    if not_after > 2**53 - 1:
        return None
    return {
        "depth": "basic" if m.group(1) == "b" else "deep",
        "size": {"s": "small", "m": "medium", "l": "large"}[m.group(2)],
        "multisig": m.group(3) == "1",
        "premium": m.group(4) == "1",
        "not_after": not_after,
    }


def wallet_check_size(upload: Dict[str, Any]) -> str:
    """A Deep dive's price size for the transfers the read found (decision D1:
    up to 1k small, up to 5k medium, else large)."""
    n = len(upload["transfers"])
    return "small" if n <= 1_000 else ("medium" if n <= 5_000 else "large")


def parse_quote(body: Any, asked: Dict[str, Any]) -> WalletCheckQuote:
    """Parses a quote answer. ``asked`` is ``{depth, size, multisig, premium}``."""
    b = body
    if not _is_obj(b):
        raise _malformed("the quote")
    price_keys = b.get("priceKeys")
    breakdown = b.get("breakdown")
    ok = (
        b.get("depth") == asked["depth"]
        and b.get("size") == asked["size"]
        and b.get("multisig") is asked["multisig"]
        and b.get("premium") is asked["premium"]
        and b.get("service") == "check"
        and isinstance(price_keys, list)
        and 1 <= len(price_keys) <= 8
        and all(isinstance(k, str) and _PRICE_KEY.fullmatch(k) for k in price_keys)
        and isinstance(breakdown, list)
        and len(breakdown) == len(price_keys)
        and all(
            _is_obj(x) and x.get("key") == price_keys[i] and _is_count(x.get("credits"))
            for i, x in enumerate(breakdown)
        )
        and _is_count(b.get("price"))
        and b["price"] >= 1
        and sum(x["credits"] for x in breakdown) == b["price"]
        and _is_count(b.get("cap"))
        and b["price"] <= b["cap"]
        and isinstance(b.get("ref"), str)
        and _REF.fullmatch(b["ref"]) is not None
        and _is_ms(b.get("notAfter"))
        and _is_ms(b.get("holdMs"))
        and _nullable(b.get("freeEligible"), _is_bool)
        and _nullable(b.get("freeReason"), lambda v: _is_str(v, 32))
        and _nullable(b.get("freeNextAt"), _is_ms)
        and _is_str(b.get("disclaimer"))
        and len(b["disclaimer"]) > 0
    )
    if not ok:
        raise _malformed("the quote")
    ref = parse_check_ref(b["ref"])
    # The ref must price what the quote says it prices.
    if (
        not ref
        or ref["depth"] != asked["depth"]
        or ref["size"] != asked["size"]
        or ref["multisig"] != asked["multisig"]
        or ref["premium"] != asked["premium"]
    ):
        raise _malformed("the quote")
    if asked["depth"] == "basic" and price_keys != ["check.basic"]:
        raise _malformed("the quote")
    if asked["depth"] == "deep" and price_keys[0] != f"check.deep.{asked['size'][0]}":
        raise _malformed("the quote")
    return WalletCheckQuote(
        depth=asked["depth"],
        size=asked["size"],
        multisig=asked["multisig"],
        premium=asked["premium"],
        service="check",
        price_keys=list(price_keys),
        breakdown=[{"key": x["key"], "credits": _int(x["credits"])} for x in breakdown],
        price=_int(b["price"]),
        cap=_int(b["cap"]),
        ref=b["ref"],
        not_after=_int(b["notAfter"]),
        hold_ms=_int(b["holdMs"]),
        free_eligible=b["freeEligible"],
        free_reason=b["freeReason"],
        free_next_at=None if b["freeNextAt"] is None else _int(b["freeNextAt"]),
        disclaimer=b["disclaimer"],
    )


def _is_report(r: Any) -> bool:
    if not _is_obj(r):
        return False
    s, w, v = r.get("score"), r.get("writer"), r.get("verification")
    return (
        r.get("v") == 1
        and r.get("chain") in _CHAINS
        and is_tron_address(r.get("address"))
        and r.get("depth") in _DEPTHS
        and _is_ms(r.get("generatedAt"))
        and _is_count(r.get("engineVersion"))
        and _is_obj(s)
        and _nullable(s.get("value"), _is_score)
        and (s.get("band") is None or (_is_obj(s["band"]) and _is_band(s["band"].get("id"))))
        and isinstance(s.get("signals"), list)
        and isinstance(s.get("top3"), list)
        and _is_obj(w)
        and _is_obj(w.get("walletType"))
        and _is_str(w.get("headline"), 400)
        and isinstance(w.get("facts"), list)
        and isinstance(w.get("patterns"), list)
        and isinstance(w.get("changes"), list)
        and isinstance(w.get("caveats"), list)
        and _is_obj(v)
        and _is_count(v.get("spotChecks"))
        and _is_count(v.get("passed"))
        and _is_bool(v.get("verified"))
        and _is_str(r.get("disclaimer"))
        and len(r["disclaimer"]) > 0
    )


def parse_result(
    body: Any,
    *,
    address: Optional[str] = None,
    ref: Optional[str] = None,
    owner: bool = False,
) -> WalletCheckResult:
    """Parses a check answer (``POST /api/check``, ``GET /api/check/report/:id``).
    ``address`` pins which address the report must be about."""
    b = body

    def bad() -> WalletCheckUnavailableError:
        return _malformed("the check", ref)

    if not _is_obj(b):
        raise bad()
    ok = (
        isinstance(b.get("id"), str)
        and _HEX32.fullmatch(b["id"]) is not None
        and _is_report(b.get("report"))
        and _nullable(b.get("score"), _is_score)
        and _nullable(b.get("band"), _is_band)
        and _is_bool(b.get("cached"))
        and _is_bool(b.get("older"))
        and _nullable(b.get("checkedAt"), _is_ms)
        and b.get("depth") in _DEPTHS
        and b.get("requestedDepth") in _DEPTHS
        and _is_count(b.get("price"))
        and _is_bool(b.get("charged"))
        and _is_bool(b.get("free"))
        and _is_bool(b.get("chargePending"))
        and _is_bool(b.get("verified"))
        and (b.get("verificationNote") is None or _is_str(b["verificationNote"], 400))
        and "share" in b
        and b["share"] is None
        and _is_str(b.get("disclaimer"))
        and len(b["disclaimer"]) > 0
        and (not owner or _is_bool(b.get("shared")))
    )
    if not ok:
        raise bad()
    report = b["report"]
    # The answer must agree with itself: the score and band the backend put in
    # the report are the ones it serves, and the report is about this address.
    report_band = report["score"]["band"]["id"] if report["score"].get("band") else None
    if (
        report["score"].get("value") != b["score"]
        or report_band != b["band"]
        or report["depth"] != b["depth"]
    ):
        raise bad()
    if address and report["address"] != address:
        raise bad()
    if (b["free"] and b["price"] != 0) or (b["charged"] and b["free"]):
        raise bad()
    return WalletCheckResult(
        id=b["id"],
        report=report,
        score=None if b["score"] is None else _int(b["score"]),
        band=b["band"],
        cached=b["cached"],
        older=b["older"],
        checked_at=None if b["checkedAt"] is None else _int(b["checkedAt"]),
        depth=b["depth"],
        requested_depth=b["requestedDepth"],
        price=_int(b["price"]),
        charged=b["charged"],
        free=b["free"],
        charge_pending=b["chargePending"],
        verified=b["verified"],
        verification_note=b["verificationNote"] if isinstance(b.get("verificationNote"), str) else None,
        share=None,
        disclaimer=b["disclaimer"],
        ref=ref or None,
        shared=b["shared"] if owner else None,
    )


def parse_page(body: Any, limit: int) -> WalletCheckPage:
    if not _is_obj(body) or not isinstance(body.get("items"), list) or len(body["items"]) > limit:
        raise _malformed("the list")
    cursor = body.get("nextCursor")
    if not _nullable(cursor, lambda v: isinstance(v, str) and _CURSOR.fullmatch(v) is not None):
        raise _malformed("the list")
    items: List[WalletCheckSummary] = []
    for it in body["items"]:
        ok = (
            _is_obj(it)
            and isinstance(it.get("id"), str)
            and _HEX32.fullmatch(it["id"]) is not None
            and it.get("chain") in _CHAINS
            and is_tron_address(it.get("address"))
            and it.get("depth") in _DEPTHS
            and it.get("requestedDepth") in _DEPTHS
            and _nullable(it.get("score"), _is_score)
            and _nullable(it.get("band"), _is_band)
            and _is_count(it.get("credits"))
            and _is_bool(it.get("free"))
            and _is_bool(it.get("cached"))
            and _is_bool(it.get("shared"))
            and it.get("status") in ("charged", "free", "charge_pending")
            and _nullable(it.get("checkedAt"), _is_ms)
            and _is_ms(it.get("createdAt"))
        )
        if not ok:
            raise _malformed("the list")
        items.append(
            WalletCheckSummary(
                id=it["id"],
                chain=it["chain"],
                address=it["address"],
                depth=it["depth"],
                requested_depth=it["requestedDepth"],
                score=None if it["score"] is None else _int(it["score"]),
                band=it["band"],
                credits=_int(it["credits"]),
                free=it["free"],
                cached=it["cached"],
                shared=it["shared"],
                status=it["status"],
                checked_at=None if it["checkedAt"] is None else _int(it["checkedAt"]),
                created_at=_int(it["createdAt"]),
            )
        )
    return WalletCheckPage(items=items, next_cursor=cursor)


def parse_share(body: Any, check_id: str) -> WalletCheckShare:
    ok = (
        _is_obj(body)
        and body.get("id") == check_id
        and isinstance(body.get("token"), str)
        and re.fullmatch(r"[A-Za-z0-9_-]{43}", body["token"]) is not None
        and _is_str(body.get("url"), 512)
        and re.match(r"https?://", body["url"]) is not None
        and _is_ms(body.get("sharedAt"))
    )
    if not ok:
        raise _malformed("the share link")
    return WalletCheckShare(
        id=check_id, token=body["token"], url=body["url"], shared_at=_int(body["sharedAt"])
    )


def plans_configured(plans: Optional[str], plans_config: Optional[str]) -> bool:
    """Whether ``plans`` and ``plansConfig`` are both set (64 hex): checks can
    sign their hold on this network."""
    return (
        isinstance(plans, str)
        and _HEX64.fullmatch(plans) is not None
        and isinstance(plans_config, str)
        and _HEX64.fullmatch(plans_config) is not None
    )


# -- the flow --------------------------------------------------------------------


@dataclass
class WalletCheckContext:
    """What the flow needs from the client: kept narrow so the client keeps its
    keys.

    * ``identity`` / ``api_base_url`` - who and where.
    * ``sign(route_tag, body_text)`` - the ``X-Varnir-*`` headers from the
      identity's own key over ``"<route_tag>\\n<ts>\\n<body>"``; check routes pass
      ``"<METHOD> <path+query>"``.
    * ``submit_hold(owner)`` - signs and submits Varnir.Plans ``holdService``;
      returns the umid, raises the ledger's refusal.
    * ``retry_delay`` - seconds between "hold placed" and "the backend sees it"
      retries (times the attempt number + 1).
    * ``sleep`` - waits ``seconds``; replaceable for tests.
    """

    identity: str
    api_base_url: str
    sign: Callable[[str, str], Dict[str, str]]
    submit_hold: Callable[[Dict[str, Any]], str]
    retry_delay: float = 1.5
    sleep: Callable[[float], None] = time.sleep


@dataclass
class _ApiAnswer:
    status: int
    body: Any
    retry_after_ms: Optional[int] = None


def check_api(
    ctx: WalletCheckContext,
    method: str,
    path: str,
    *,
    body: Optional[str] = None,
    cancel: Optional[threading.Event] = None,
    ref: Optional[str] = None,
) -> _ApiAnswer:
    """One call to the check API. A network failure becomes
    :class:`WalletCheckUnavailableError` carrying ``ref``."""
    body_text = body if body is not None else ""
    headers = {
        **({"content-type": "application/json"} if body is not None else {}),
        # Signed over this request's own method, path and query, exactly as sent
        # (the backend recomputes it), so a signature can't be replayed against
        # another report or read.
        **ctx.sign(f"{method} {path}", body_text),
    }
    request = urllib.request.Request(
        f"{ctx.api_base_url.rstrip('/')}{path}",
        data=body.encode("utf-8") if body is not None else None,
        method=method,
        headers=headers,
    )
    if cancel is not None and cancel.is_set():
        raise CheckCancelledError(ref)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            status = response.status
            raw = response.read().decode("utf-8")
            header_value = response.headers.get("retry-after") if response.headers else None
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read().decode("utf-8")
        except Exception:
            raw = ""
        header_value = exc.headers.get("retry-after") if exc.headers else None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise WalletCheckUnavailableError(
            f"Couldn't reach the check service: {exc}", server_code="network", ref=ref
        )
    try:
        parsed: Any = json.loads(raw)
    except ValueError:
        parsed = None
    retry_after_ms: Optional[int] = None
    try:
        seconds = float(header_value) if header_value is not None else 0.0
        if seconds > 0 and seconds == seconds and seconds != float("inf"):
            retry_after_ms = int(seconds * 1000)
    except (TypeError, ValueError):
        retry_after_ms = None
    return _ApiAnswer(status, parsed, retry_after_ms)


def _validate_quote_options(
    depth: Optional[str], size: Optional[str], multisig: Optional[bool], premium: Optional[bool]
) -> Dict[str, Any]:
    asked = {
        "depth": depth if depth is not None else "basic",
        "size": size if size is not None else "small",
        "multisig": multisig if multisig is not None else False,
        "premium": premium if premium is not None else False,
    }
    if asked["depth"] not in _DEPTHS:
        raise VarnirError(VarnirErrorCode.VALIDATION, "depth must be 'basic' or 'deep'.")
    if asked["size"] not in _SIZES:
        raise VarnirError(VarnirErrorCode.VALIDATION, "size must be 'small', 'medium' or 'large'.")
    if not isinstance(asked["multisig"], bool) or not isinstance(asked["premium"], bool):
        raise VarnirError(VarnirErrorCode.VALIDATION, "multisig and premium must be true or false.")
    if asked["depth"] == "basic" and (
        asked["multisig"] or asked["premium"] or asked["size"] != "small"
    ):
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            "Size, signer recovery and the premium model are Deep dive options.",
        )
    return asked


def quote_wallet_check(
    ctx: WalletCheckContext,
    *,
    depth: Optional[str] = None,
    size: Optional[str] = None,
    multisig: Optional[bool] = None,
    premium: Optional[bool] = None,
    cancel: Optional[threading.Event] = None,
) -> WalletCheckQuote:
    asked = _validate_quote_options(depth, size, multisig, premium)
    query = [("depth", asked["depth"])]
    if asked["depth"] == "deep":
        query.append(("size", asked["size"]))
        query.append(("multisig", "1" if asked["multisig"] else "0"))
        query.append(("premium", "1" if asked["premium"] else "0"))
    query.append(("identity", ctx.identity))
    answer = check_api(ctx, "GET", f"/api/check/quote?{urllib.parse.urlencode(query)}", cancel=cancel)
    if answer.status != 200:
        raise wallet_check_failure(answer.status, answer.body, None, answer.retry_after_ms)
    return parse_quote(answer.body, asked)


def with_proxy_fallback(
    ctx: WalletCheckContext,
    direct: Callable[..., FetchResponse],
    chain: str,
    cancel: Optional[threading.Event] = None,
) -> Callable[..., FetchResponse]:
    """Wraps the TronGrid fetch: on a 429 / 403 or a network error from TronGrid,
    this and every later read go through the backend's signed proxy
    (``GET /api/check/chain/...``), whose next-page links are turned back into
    TronGrid ones so the reader's same-host rule still holds."""
    base = TRONGRID_BASE[chain]
    state = {"via_proxy": False}

    def proxy(url: str, headers: Optional[Dict[str, str]] = None) -> FetchResponse:
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        query = [(k, v) for k, v in query if k != "identity"]
        query.append(("identity", ctx.identity))
        if chain != "tron":
            query = [(k, v) for k, v in query if k != "chain"] + [("chain", chain)]
        path = f"/api/check/chain{parts.path}?{urllib.parse.urlencode(query)}"
        request = urllib.request.Request(
            f"{ctx.api_base_url.rstrip('/')}{path}", headers=ctx.sign(f"GET {path}", ""), method="GET"
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                status = response.status
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return FetchResponse(False, exc.code, None)
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        meta = body.get("meta") if _is_obj(body) else None
        links = meta.get("links") if _is_obj(meta) else None
        if _is_obj(links) and isinstance(links.get("next"), str):
            prefix = "/api/check/chain/"
            try:
                nxt = urllib.parse.urlsplit(links["next"])
                if nxt.path.startswith(prefix):
                    kept = [
                        (k, v)
                        for k, v in urllib.parse.parse_qsl(nxt.query, keep_blank_values=True)
                        if k not in ("chain", "identity")
                    ]
                    rebuilt = f"{base}/{nxt.path[len(prefix):]}"
                    links["next"] = rebuilt + (f"?{urllib.parse.urlencode(kept)}" if kept else "")
                else:
                    del links["next"]
            except ValueError:
                del links["next"]
        return FetchResponse(True, status, body)

    def wrapped(url: str, headers: Optional[Dict[str, str]] = None) -> FetchResponse:
        if not state["via_proxy"]:
            try:
                res = direct(url, headers=headers)
                if res.status not in (429, 403):
                    return res
            except CheckCancelledError:
                raise
            except Exception:
                if cancel is not None and cancel.is_set():
                    raise
            state["via_proxy"] = True
        return proxy(url, headers)

    return wrapped


def _validate_check_options(
    address: Any,
    chain: Optional[str],
    depth: Optional[str],
    max_price: Optional[int],
    premium: Optional[bool],
    refresh: Optional[bool],
    ref: Optional[str],
) -> None:
    def fail(message: str) -> None:
        raise VarnirError(VarnirErrorCode.VALIDATION, f"check_wallet: {message}")

    if not is_tron_address(address):
        fail("address must be a TRON address (base58check, starts with T).")
    if chain is not None and chain not in _CHAINS:
        fail("chain must be 'tron' or 'tron-nile'.")
    if depth is not None and depth not in _DEPTHS:
        fail("depth must be 'basic' or 'deep'.")
    if max_price is not None and not (
        isinstance(max_price, int) and not isinstance(max_price, bool) and max_price >= 1
    ):
        fail("max_price must be a whole number of credits, 1 or more.")
    if premium is not None and not isinstance(premium, bool):
        fail("premium must be true or false.")
    if refresh is not None and not isinstance(refresh, bool):
        fail("refresh must be true or false.")
    if ref is not None:
        parsed = parse_check_ref(ref)
        if not parsed:
            fail("ref must be the ref of an earlier check (err.ref or result.ref).")
        if depth is not None and parsed["depth"] != depth:
            fail(f"ref was quoted for a {parsed['depth']} check, not {depth}.")
        if premium is not None and parsed["premium"] != premium:
            fail("ref was quoted with a different premium option.")
    if premium and (depth or "basic") != "deep":
        fail("premium is a Deep dive option.")


def run_wallet_check(
    ctx: WalletCheckContext,
    address: str,
    *,
    chain: Optional[str] = None,
    depth: Optional[str] = None,
    premium: Optional[bool] = None,
    refresh: Optional[bool] = None,
    max_price: Optional[int] = None,
    ref: Optional[str] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
    cancel: Optional[threading.Event] = None,
    fetch: Optional[Callable[..., FetchResponse]] = None,
    fetch_options: Optional[Dict[str, Any]] = None,
    now: Optional[Callable[[], int]] = None,
    sleep: Optional[Callable[[float, Optional[threading.Event]], None]] = None,
) -> WalletCheckResult:
    """The whole wallet check; see this module's docstring.

    NOT PINNED (the vectors record only the first request, the quote): the
    validation, the retry-with-ref pricing, the TronGrid read and its proxy
    fallback, a Deep dive's re-quote, the credit hold, the 409 ``hold_missing``
    retry and cancellation are transcribed from the reference.
    """
    _validate_check_options(address, chain, depth, max_price, premium, refresh, ref)
    the_chain = chain or "tron"
    from_ref = parse_check_ref(ref) if ref is not None else None
    the_depth = (from_ref["depth"] if from_ref else None) or depth or "basic"
    the_premium = (from_ref["premium"] if from_ref else None)
    if the_premium is None:
        the_premium = premium if premium is not None else False

    def progress(event: Dict[str, Any]) -> None:
        if on_progress:
            on_progress(event)

    def check_abort(with_ref: Optional[str] = None) -> None:
        if cancel is not None and cancel.is_set():
            raise CheckCancelledError(with_ref)

    def guard(price: int, with_ref: Optional[str] = None) -> None:
        if max_price is not None and price > max_price:
            raise PriceTooHighError(price, max_price, ref=with_ref)

    check_abort()

    # 1. Quote. A retry prices its own ref's request; a new Deep dive guesses
    #    small and single-key first, so an obviously-too-expensive check is
    #    refused before the chain is read.
    progress({"stage": "quote"})
    if from_ref:
        first = {
            "depth": from_ref["depth"],
            "size": from_ref["size"],
            "multisig": from_ref["multisig"],
            "premium": from_ref["premium"],
        }
    else:
        first = {"depth": the_depth, "size": "small", "multisig": False, "premium": the_premium}
    quote = quote_wallet_check(ctx, cancel=cancel, **first)
    if not from_ref and not quote.free_eligible:
        guard(quote.price)
    check_abort()

    # 2. Read the chain from this host.
    clock = now or (lambda: int(time.time() * 1000))
    direct = fetch or default_fetch
    try:
        upload = fetch_tron_upload(
            address,
            the_depth,
            fetch=with_proxy_fallback(ctx, direct, the_chain, cancel),
            now=clock,
            sleep=sleep,
            on_progress=lambda p: progress({"stage": "read", **p}),
            cancel=cancel,
            chain=the_chain,
            options=fetch_options,
        )
    except CheckCancelledError:
        raise CheckCancelledError(ref)
    except Exception as exc:
        if cancel is not None and cancel.is_set():
            raise CheckCancelledError(ref)
        raise WalletCheckUnavailableError(
            str(exc) or "Couldn't read the chain.", server_code="chain_read", ref=ref
        )
    check_abort(ref)

    # 3. A new Deep dive is priced by what the read found.
    if not from_ref and the_depth == "deep":
        size = wallet_check_size(upload)
        multisig = is_multi_key_account(upload["account"])
        if size != quote.size or multisig != quote.multisig:
            quote = quote_wallet_check(
                ctx, depth=the_depth, size=size, multisig=multisig, premium=the_premium, cancel=cancel
            )
    the_ref = ref or quote.ref
    not_after = from_ref["not_after"] if from_ref else quote.not_after

    held = False

    def place_hold() -> None:
        nonlocal held
        guard(quote.price, the_ref)
        check_abort(the_ref)
        progress({"stage": "hold", "ref": the_ref, "credits": quote.price})
        try:
            ctx.submit_hold(
                {
                    "service": "check",
                    "priceKeys": quote.price_keys,
                    "credits": quote.price,
                    "ref": the_ref,
                    "notAfter": not_after,
                }
            )
        except Exception as exc:
            mapped = hold_failure(exc, the_ref)
            # A retry whose ref was already captured or released: the run's
            # stored answer (or its refusal) is the backend's to give.
            if not (
                from_ref
                and isinstance(exc, VarnirError)
                and re.search(r"was already settled", exc.message, re.IGNORECASE)
            ):
                raise mapped
        held = True

    # 4. The hold (skipped while free; a retry posts first and holds only if it must).
    if not from_ref and not quote.free_eligible:
        place_hold()

    # 5. Run. A missing hold is placed once; a just-placed hold may take a
    #    moment to be visible to the backend's ledger read.
    payload: Dict[str, Any] = {"owner": ctx.identity, "depth": the_depth, "ref": the_ref, "upload": upload}
    if refresh is not None:
        payload["refresh"] = refresh
    body_text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    # As the reference's `for (attempt = 0; ; attempt++)`: every pass counts,
    # including the one that placed the hold.
    for attempt in itertools.count():
        check_abort(the_ref)
        progress({"stage": "check", "ref": the_ref})
        answer = check_api(ctx, "POST", "/api/check", body=body_text, cancel=cancel, ref=the_ref)
        if answer.status in (200, 202):
            result = parse_result(answer.body, address=address, ref=the_ref)
            if answer.status == 202 or result.charge_pending:
                raise ChargePendingError(result, status=answer.status, ref=the_ref)
            return result
        missing = (
            answer.status == 409
            and _is_obj(answer.body)
            and answer.body.get("error") == "hold_missing"
        )
        if missing and not held:
            place_hold()
            continue
        if missing and attempt < 3:
            ctx.sleep(ctx.retry_delay * (attempt + 1))
            continue
        raise wallet_check_failure(answer.status, answer.body, the_ref, answer.retry_after_ms)


def list_wallet_checks(
    ctx: WalletCheckContext, *, limit: Optional[int] = None, cursor: Optional[str] = None
) -> WalletCheckPage:
    the_limit = limit if limit is not None else 20
    if (
        isinstance(the_limit, bool)
        or not isinstance(the_limit, int)
        or the_limit < 1
        or the_limit > 50
    ):
        raise VarnirError(VarnirErrorCode.VALIDATION, "list_wallet_checks: limit must be 1 to 50.")
    if cursor is not None and (not isinstance(cursor, str) or not _CURSOR.fullmatch(cursor)):
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            "list_wallet_checks: cursor must be a next_cursor from an earlier page.",
        )
    query = [("identity", ctx.identity), ("limit", str(the_limit))]
    if cursor:
        query.append(("cursor", cursor))
    answer = check_api(ctx, "GET", f"/api/check/reports?{urllib.parse.urlencode(query)}")
    if answer.status != 200:
        raise wallet_check_failure(answer.status, answer.body, None, answer.retry_after_ms)
    return parse_page(answer.body, the_limit)


def _require_id(check_id: Any, method: str) -> None:
    if not isinstance(check_id, str) or not _HEX32.fullmatch(check_id):
        raise VarnirError(VarnirErrorCode.VALIDATION, f"{method}: id must be a check id (32 hex).")


def get_wallet_check(ctx: WalletCheckContext, check_id: str) -> Optional[WalletCheckResult]:
    _require_id(check_id, "get_wallet_check")
    query = urllib.parse.urlencode([("identity", ctx.identity)])
    answer = check_api(ctx, "GET", f"/api/check/report/{check_id}?{query}")
    if answer.status == 404:
        return None
    if answer.status != 200:
        raise wallet_check_failure(answer.status, answer.body, None, answer.retry_after_ms)
    result = parse_result(answer.body, owner=True)
    if result.id != check_id:
        raise _malformed("the check")
    return result


def share_wallet_check(ctx: WalletCheckContext, check_id: str) -> WalletCheckShare:
    _require_id(check_id, "share_wallet_check")
    answer = check_api(
        ctx,
        "POST",
        f"/api/check/report/{check_id}/share",
        body=json.dumps({"owner": ctx.identity}, separators=(",", ":"), ensure_ascii=False),
    )
    if answer.status != 200:
        raise wallet_check_failure(answer.status, answer.body, None, answer.retry_after_ms)
    return parse_share(answer.body, check_id)


def revoke_wallet_check_share(ctx: WalletCheckContext, check_id: str) -> None:
    _require_id(check_id, "revoke_wallet_check_share")
    query = urllib.parse.urlencode([("identity", ctx.identity)])
    answer = check_api(ctx, "DELETE", f"/api/check/report/{check_id}/share?{query}")
    if answer.status != 200:
        raise wallet_check_failure(answer.status, answer.body, None, answer.retry_after_ms)
    if (
        not _is_obj(answer.body)
        or answer.body.get("id") != check_id
        or answer.body.get("shared") is not False
    ):
        raise _malformed("the share change")
