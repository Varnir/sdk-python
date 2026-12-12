"""``verify_webhook_signature`` / ``verify_webhook_request`` - the receiver's
half of the ``X-Varnir-Signature`` scheme
(the scanner's webhook-security.ts).

Ported from a monorepo-only TypeScript SDK test, ``webhook-verify.test.ts`` (commit
bc1072e). The expected signatures are NOT produced by the code under test, nor
by Python's :mod:`hmac`: they are hard-coded values computed with the
``openssl dgst -sha256 -hmac`` CLI and then confirmed by the TypeScript
reference's verifier, whose HMAC is ``@noble/hashes`` (pure JS, no OpenSSL) -
so two unrelated implementations agree on every vector below.
"""

from __future__ import annotations

import http.client
import io
import time

import pytest

from varnir import (
    WEBHOOK_SIGNATURE_HEADER,
    WEBHOOK_TIMESTAMP_HEADER,
    WEBHOOK_TOLERANCE_SECONDS,
    verify_webhook_request,
    verify_webhook_signature,
)

SECRET = "whsec_3f9a1c2e7b4d6a8f0e1d2c3b4a5f6e7d"
NOW = 1_767_225_600  # 2026-01-01T00:00:00Z, unix seconds
TIMESTAMP = str(NOW)
# Non-ASCII on purpose: the message is BYTES, and a UTF-8 slip shows up here.
BODY = '{"event":"invoice.paid","invoiceId":"inv_42","amount":"1.5","memo":"café ☕"}'

#: hex HMAC-SHA256(secret, f"{NOW + offset}.{BODY}"), by offset in seconds.
HMAC_BY_OFFSET = {
    0: "f829d9ba9182c3277dcab44d9f2fefe9ce3e6d56e7fa8e3b61b355d289e3c065",
    -300: "942346097358a77ce11f958d7bbefac4b2f64507e676c5d7f3563ceb83988f9a",
    300: "5513fa0b680bb4dda05c26335e1cdfd64462cff9567cd47c4667ff93764f2d66",
    -301: "030072f64df07c8fe4454744c06ca7efcf503c8a865943e95850c031997dbafa",
    301: "0a9b25c5576886a300b559c112d839acb9a5ff889e87f0fd50a2c03024a4a13f",
    -600: "0975d5da5fbf197cd29b00a892c22a065d5861ef535b7799801d6afbf94d0d2e",
    -10: "701c90bc3643cef94b5f29e7b872b8598bf6b96a9b9d891846260f2c0acdba96",
    -86400: "4d756df483d8f2f8bbab50224401609f62b82967f55c490bc1ef4f86d0331857",
}
#: Not valid UTF-8: a verifier that decoded the bytes first would rewrite them.
RAW_BYTES = bytes([0x7B, 0xFF, 0xFE, 0x00, 0x7D])
#: hex HMAC-SHA256(secret, b"1767225600." + RAW_BYTES)
RAW_BYTES_HMAC = "5f2694c19543b21bc9de52fae563d0bcf8bc1a6bb2202b7544599a7f681aa2ce"

GOOD = f"v1={HMAC_BY_OFFSET[0]}"


def verify(**overrides) -> bool:
    args = dict(secret=SECRET, body=BODY, timestamp=TIMESTAMP, signature=GOOD, now=NOW)
    args.update(overrides)
    secret, body, timestamp, signature = (args.pop(k) for k in ("secret", "body", "timestamp", "signature"))
    return verify_webhook_signature(secret, body, timestamp, signature, **args)


def at(offset: int, **overrides) -> bool:
    return verify(timestamp=str(NOW + offset), signature=f"v1={HMAC_BY_OFFSET[offset]}", **overrides)


def test_constants_match_the_sender():
    assert WEBHOOK_TIMESTAMP_HEADER == "x-varnir-timestamp"
    assert WEBHOOK_SIGNATURE_HEADER == "x-varnir-signature"
    assert WEBHOOK_TOLERANCE_SECONDS == 300


# --- The independent vectors verify. ---


def test_an_independent_vector_verifies():
    assert verify() is True


def test_uppercase_hex_from_a_lenient_sender_still_verifies():
    assert verify(signature="v1=" + HMAC_BY_OFFSET[0].upper()) is True


# --- Tampering. ---


@pytest.mark.parametrize(
    "overrides",
    [
        {"body": BODY.replace("1.5", "15")},
        {"body": BODY + "\n"},  # raw bytes, exactly
        {"body": '{"event": "invoice.paid", "invoiceId": "inv_42", "amount": "1.5", "memo": "café ☕"}'},  # re-serialised
        {"timestamp": str(NOW + 1)},  # still in tolerance, but not what was signed
        {"signature": GOOD[:-1] + ("1" if GOOD.endswith("0") else "0")},
        {"secret": SECRET + "x"},
        {"secret": ""},
    ],
)
def test_tampering_fails(overrides):
    assert verify(**overrides) is False


# --- Tolerance, both directions. ---


def test_tolerance_boundaries():
    assert at(-300) is True  # exactly 300 s old: inclusive
    assert at(300) is True  # exactly 300 s ahead: inclusive
    assert at(-301) is False  # stale
    assert at(301) is False  # future
    assert at(-86400) is False


def test_tolerance_is_adjustable_both_ways():
    assert at(-600) is False
    assert at(-600, tolerance_seconds=900) is True
    assert at(-10) is True
    assert at(-10, tolerance_seconds=5) is False


def test_now_accepts_a_fractional_clock():
    assert at(-300, now=NOW + 0.999) is True
    assert at(-300, now=NOW + 1) is False


def test_default_clock_is_time_time(monkeypatch):
    monkeypatch.setattr("varnir.webhooks.time.time", lambda: NOW + 0.5)
    assert verify_webhook_signature(SECRET, BODY, TIMESTAMP, GOOD) is True
    monkeypatch.setattr("varnir.webhooks.time.time", lambda: NOW + 301)
    assert verify_webhook_signature(SECRET, BODY, TIMESTAMP, GOOD) is False


# --- Malformed headers: False, never a raise. ---


@pytest.mark.parametrize(
    "signature",
    [
        HMAC_BY_OFFSET[0],  # bare hex, the old unstamped scheme
        "v2=" + HMAC_BY_OFFSET[0],
        "V1=" + HMAC_BY_OFFSET[0],
        None,
        "",
        GOOD[:20],
        GOOD + "00",
        "v1=" + "g" * 64,
    ],
)
def test_malformed_signature_is_false(signature):
    assert verify(signature=signature) is False


@pytest.mark.parametrize(
    "timestamp",
    [None, "", "abc", "1767225600.5", "-1767225600", "+1767225600", "1.7672256e9", " ", "0x69559b00", "١٧٦٧٢٢٥٦٠٠"],
)
def test_non_integer_timestamp_is_false(timestamp):
    assert verify(timestamp=timestamp) is False


def test_surrounding_whitespace_is_trimmed_like_the_reference():
    assert verify(timestamp=f" {TIMESTAMP} ", signature=f" {GOOD}\t") is True


def test_garbage_types_are_false_not_a_raise():
    assert verify_webhook_signature(42, None, {}, []) is False  # type: ignore[arg-type]
    assert verify(body=None) is False
    assert verify(body=12) is False
    assert verify(now="not a clock") is False


# --- Bytes. ---


def test_byte_bodies():
    raw = BODY.encode("utf-8")
    assert verify(body=raw) is True
    assert verify(body=bytearray(raw)) is True
    assert verify(body=memoryview(raw)) is True


def test_non_utf8_byte_body_verifies_byte_for_byte():
    sig = f"v1={RAW_BYTES_HMAC}"
    assert verify(body=RAW_BYTES, signature=sig) is True
    assert verify(body=bytes([0x7B, 0xFF, 0xFE, 0x01, 0x7D]), signature=sig) is False


# --- verify_webhook_request: header lookup. ---


def _http_message(*pairs) -> http.client.HTTPMessage:
    raw = "".join(f"{k}: {v}\r\n" for k, v in pairs) + "\r\n"
    return http.client.parse_headers(io.BytesIO(raw.encode("latin-1")))


def test_request_with_lowercase_dict():
    headers = {"x-varnir-timestamp": TIMESTAMP, "x-varnir-signature": GOOD, "host": "example.test"}
    assert verify_webhook_request(SECRET, BODY, headers, now=NOW) is True


def test_request_with_mixed_case_dict_and_bytes_body():
    headers = {"X-VARNIR-TIMESTAMP": TIMESTAMP, "X-Varnir-Signature": GOOD}
    assert verify_webhook_request(SECRET, BODY.encode("utf-8"), headers, now=NOW) is True


def test_request_with_single_element_lists():
    headers = {"x-varnir-timestamp": [TIMESTAMP], "x-varnir-signature": [GOOD]}
    assert verify_webhook_request(SECRET, BODY, headers, now=NOW) is True


def test_request_with_an_http_message():
    headers = _http_message(("X-Varnir-Timestamp", TIMESTAMP), ("X-Varnir-Signature", GOOD))
    assert verify_webhook_request(SECRET, BODY, headers, now=NOW) is True


def test_header_sent_twice_is_missing():
    assert verify_webhook_request(
        SECRET, BODY, {"x-varnir-timestamp": TIMESTAMP, "x-varnir-signature": [GOOD, GOOD]}, now=NOW
    ) is False
    assert verify_webhook_request(
        SECRET,
        BODY,
        _http_message(("X-Varnir-Timestamp", TIMESTAMP), ("X-Varnir-Signature", GOOD), ("x-varnir-signature", GOOD)),
        now=NOW,
    ) is False


def test_request_missing_or_stale_is_false():
    assert verify_webhook_request(SECRET, BODY, {"x-varnir-signature": GOOD}, now=NOW) is False
    assert verify_webhook_request(SECRET, BODY, {}, now=NOW) is False
    stale = {"x-varnir-timestamp": TIMESTAMP, "x-varnir-signature": GOOD}
    assert verify_webhook_request(SECRET, BODY, stale, now=NOW + 301) is False
    assert verify_webhook_request(SECRET, BODY, stale, now=NOW + 301, tolerance_seconds=301) is True


def test_request_with_unusable_headers_is_false_not_a_raise():
    assert verify_webhook_request(SECRET, BODY, None, now=NOW) is False
    assert verify_webhook_request(SECRET, BODY, "x-varnir-timestamp", now=NOW) is False
    assert verify_webhook_request(SECRET, BODY, 42, now=NOW) is False


def test_a_fresh_delivery_with_the_real_clock():
    """No injected clock: the one case that exercises time.time() for real,
    so its signature has to be computed here. It uses hmac only to SIGN a
    fresh delivery; every fixed-vector case above is independent of it."""
    import hashlib
    import hmac

    ts = str(int(time.time()))
    sig = hmac.new(SECRET.encode(), f"{ts}.{BODY}".encode(), hashlib.sha256).hexdigest()
    assert verify_webhook_signature(SECRET, BODY, ts, f"v1={sig}") is True
