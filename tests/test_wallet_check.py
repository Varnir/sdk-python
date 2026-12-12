"""The wallet check beyond its vectors.

``requests.json`` pins the quote request and ``results.json`` the quote, list,
get, share and revoke answers. Everything else in ``check_wallet`` is NOT PINNED
by a vector and is tested here: validation, the quote/maxPrice/Deep re-quote
order, the credit hold (a Varnir.Plans ``holdService`` signed by the owner key),
``POST /api/check`` with the 409 ``hold_missing`` retries, 202 as
``ChargePendingError``, the TronGrid reader and its signed-proxy fallback, and
cancellation.
"""

from __future__ import annotations

import json
import threading
from typing import Any, Dict, List, Optional, Tuple

import pytest

from varnir import (
    ChargePendingError,
    CheckCancelledError,
    HoldRejectedError,
    PriceTooHighError,
    VarnirClient,
    VarnirError,
    VarnirErrorCode,
    WalletCheckNotEnabledError,
    WalletCheckUnavailableError,
)
from varnir.config import network_config
from varnir.signing import public_key_for_private_key, verify_payload
from varnir.wallet_check import parse_check_ref, parse_quote, parse_result
from varnir.wallet_check_fetch import (
    FetchResponse,
    fetch_tron_upload,
    is_multi_key_account,
    is_tron_address,
    tron_hex_to_base58,
)

from test_request_vectors import Recorder, _json

TRANSPORT_FAKED = True

IDENTITY = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc"
ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
CHECK_ID = "0123456789abcdef0123456789abcdef"
FAST = {"max_rps": 10_000, "start_rps": 10_000, "min_rps": 10_000, "rps_margin_ms": 0}


def _ref(code: str = "bs00", not_after: int = 4_070_908_800_000) -> str:
    stamp = ""
    n = not_after
    while n:
        n, rem = divmod(n, 36)
        stamp = "0123456789abcdefghijklmnopqrstuvwxyz"[rem] + stamp
    return f"c1.{code}.{stamp}.{'A' * 22}.{'B' * 22}"


def _quote(code: str = "bs00", **over: Any) -> Dict[str, Any]:
    deep = code[0] == "d"
    size = {"s": "small", "m": "medium", "l": "large"}[code[1]]
    keys = [f"check.deep.{size[0]}"] if deep else ["check.basic"]
    body = {
        "depth": "deep" if deep else "basic",
        "size": size,
        "multisig": code[2] == "1",
        "premium": code[3] == "1",
        "service": "check",
        "priceKeys": keys,
        "breakdown": [{"key": keys[0], "credits": 20}],
        "price": 20,
        "cap": 1000,
        "ref": _ref(code),
        "notAfter": 4_070_908_800_000,
        "holdMs": 900_000,
        "freeEligible": False,
        "freeReason": "used",
        "freeNextAt": None,
        "disclaimer": "An internal indicator, not advice.",
    }
    body.update(over)
    return body


def _result(ref_id: str = CHECK_ID, **over: Any) -> Dict[str, Any]:
    body = {
        "id": ref_id,
        "report": {
            "v": 1,
            "chain": "tron",
            "address": ADDRESS,
            "depth": "basic",
            "generatedAt": 1_577_836_800_000,
            "engineVersion": 1,
            "score": {"value": 72, "band": {"id": "low", "min": 0, "label": "Low"}, "signals": [], "top3": []},
            "writer": {
                "walletType": {"kind": "personal"},
                "headline": "A quiet wallet.",
                "facts": [],
                "patterns": [],
                "changes": [],
                "caveats": [],
            },
            "verification": {"spotChecks": 3, "passed": 3, "verified": True},
            "disclaimer": "Not advice.",
        },
        "score": 72,
        "band": "low",
        "cached": False,
        "older": False,
        "checkedAt": 1_577_836_800_000,
        "depth": "basic",
        "requestedDepth": "basic",
        "price": 20,
        "charged": True,
        "free": False,
        "chargePending": False,
        "verified": True,
        "share": None,
        "disclaimer": "Not advice.",
    }
    body.update(over)
    return body


class Api:
    """A scripted scanner API + ledger: routes by (verb, path-without-query)."""

    def __init__(self) -> None:
        self.routes: Dict[Tuple[str, str], List[Tuple[int, Any]]] = {}
        self.log: List[Tuple[str, str, Optional[str]]] = []
        self.holds: List[Dict[str, Any]] = []
        self.hold_error: Optional[str] = None

    def script(self, verb: str, path: str, *answers: Tuple[int, Any]) -> None:
        self.routes[(verb, path)] = list(answers)

    def answer(self, verb: str, path: str, body: Optional[str]):
        self.log.append((verb, path, body))
        if verb == "POST" and body and "$tx" in body:
            tx = json.loads(body)["$tx"]
            self.holds.append(tx)
            if self.hold_error:
                return 200, json.dumps({"$summary": {"vote": 0, "commit": 0, "errors": [self.hold_error]}}), {}
            return _json(200, {"$umid": "ab" * 32, "$summary": {"commit": 1}})
        queue = self.routes.get((verb, path.split("?")[0]))
        if not queue:
            return None
        status, doc = queue.pop(0) if len(queue) > 1 else queue[0]
        return _json(status, doc)


def _client(monkeypatch, api: Api, *, plans: bool = True) -> VarnirClient:
    recorder = Recorder(api.answer)
    monkeypatch.setattr("urllib.request.urlopen", recorder.urlopen)
    monkeypatch.setattr(VarnirClient, "_wallet_check_retry_delay", 0)
    config = network_config("testnet")
    if not plans:
        config = network_config("testnet")
        config = type(config)(**{**config.__dict__, "contracts": {k: v for k, v in config.contracts.items() if k not in ("plans", "plansConfig")}})
    return VarnirClient(identity=IDENTITY, private_key=KEY, config=config)


class _Clock:
    """A clock that only moves when the reader sleeps. (A frozen clock with a
    no-op sleep hangs the pacer: it waits for time to pass that never does.)"""

    def __init__(self, start: int) -> None:
        self.t = start

    def now(self) -> int:
        return int(self.t)

    def sleep(self, ms: float, _cancel: Any = None) -> None:
        self.t += ms


def _tron_fetch(account: Optional[Dict[str, Any]] = None, status: int = 200):
    """A TronGrid that knows one empty account."""
    calls: List[str] = []

    def fetch(url: str, headers: Optional[Dict[str, str]] = None) -> FetchResponse:
        calls.append(url)
        if status != 200:
            return FetchResponse(False, status, None)
        if url.endswith(f"/v1/accounts/{ADDRESS}"):
            return FetchResponse(True, 200, {"data": [account or {"balance": 5, "create_time": 1_600_000_000_000}]})
        return FetchResponse(True, 200, {"data": []})

    fetch.calls = calls  # type: ignore[attr-defined]
    return fetch


# -- validation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"address": "not-an-address"},
        {"address": ADDRESS, "chain": "tron-shasta"},
        {"address": ADDRESS, "depth": "medium"},
        {"address": ADDRESS, "max_price": 0},
        {"address": ADDRESS, "ref": "nope"},
        {"address": ADDRESS, "premium": True},
        {"address": ADDRESS, "refresh": "yes"},
        {"address": ADDRESS, "ref": _ref("bs00"), "depth": "deep"},
    ],
)
def test_check_wallet_validates_before_anything_is_sent(monkeypatch, kwargs):
    api = Api()
    client = _client(monkeypatch, api)
    with pytest.raises(VarnirError) as excinfo:
        client.check_wallet(**kwargs)
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert api.log == []


def test_check_wallet_needs_plans_ids(monkeypatch):
    api = Api()
    client = _client(monkeypatch, api, plans=False)
    with pytest.raises(WalletCheckNotEnabledError):
        client.check_wallet(ADDRESS)
    assert api.log == []


# -- the flow --------------------------------------------------------------------------


def test_a_free_check_places_no_hold_and_posts_the_upload(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote(freeEligible=True, freeReason=None)))
    api.script("POST", "/api/check", (200, _result(price=0, charged=False, free=True)))
    client = _client(monkeypatch, api)
    stages: List[str] = []
    result = client.check_wallet(
        ADDRESS, fetch=_tron_fetch(), fetch_options=FAST, on_progress=lambda p: stages.append(p["stage"])
    )
    assert api.holds == []
    assert result.free and result.price == 0 and result.ref == _ref("bs00")
    assert result.share is None
    assert stages[0] == "quote" and stages[-1] == "check" and "read" in stages and "hold" not in stages
    post = [e for e in api.log if e[0] == "POST"][0]
    body = json.loads(post[2])
    assert list(body) == ["owner", "depth", "ref", "upload"]
    assert body["owner"] == IDENTITY and body["depth"] == "basic" and body["ref"] == _ref("bs00")
    assert body["upload"]["address"] == ADDRESS and body["upload"]["chain"] == "tron"


def test_a_paid_check_signs_the_hold_with_the_owner_key_then_posts(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (200, _result()))
    client = _client(monkeypatch, api)
    result = client.check_wallet(ADDRESS, fetch=_tron_fetch(), fetch_options=FAST, refresh=True)
    assert result.charged and result.price == 20
    (hold,) = api.holds
    assert hold["$entry"] == "holdService"
    assert hold["$contract"].startswith(client.config.contracts["plans"])
    assert hold["$i"] == {
        "owner": {
            "$stream": IDENTITY,
            "service": "check",
            "priceKeys": ["check.basic"],
            "credits": 20,
            "ref": _ref("bs00"),
            "notAfter": 4_070_908_800_000,
        }
    }
    assert hold["$o"] == {} and hold["$r"] == {"config": client.config.contracts["plansConfig"]}
    body = json.loads([e for e in api.log if e[0] == "POST" and "$tx" not in (e[2] or "")][0][2])
    assert body["refresh"] is True


def test_every_check_request_is_signed_by_the_owner_key_over_method_and_path(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote(freeEligible=True)))
    recorder_requests: List[Any] = []
    client = _client(monkeypatch, api)
    real = __import__("urllib.request").request.urlopen

    def spy(request, *a, **kw):
        recorder_requests.append(request)
        return real(request, *a, **kw)

    monkeypatch.setattr("urllib.request.urlopen", spy)
    client.quote_wallet_check()
    request = recorder_requests[0]
    headers = {k.lower(): v for k, v in request.header_items()}
    assert headers["x-varnir-api-key"] == public_key_for_private_key(KEY)
    path = request.full_url.split("scanner.varnir.site", 1)[1]
    message = f"GET {path}\n{headers['x-varnir-timestamp']}\n"
    assert verify_payload(message, headers["x-varnir-signature"], headers["x-varnir-api-key"])


def test_max_price_refuses_before_the_chain_is_read_or_a_hold_placed(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    client = _client(monkeypatch, api)
    fetch = _tron_fetch()
    with pytest.raises(PriceTooHighError) as excinfo:
        client.check_wallet(ADDRESS, max_price=10, fetch=fetch, fetch_options=FAST)
    assert (excinfo.value.price, excinfo.value.max_price) == (20, 10)
    assert fetch.calls == [] and api.holds == []


def test_max_price_does_not_refuse_a_free_check(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote(freeEligible=True, price=20)))
    api.script("POST", "/api/check", (200, _result(price=0, charged=False, free=True)))
    client = _client(monkeypatch, api)
    assert client.check_wallet(ADDRESS, max_price=1, fetch=_tron_fetch(), fetch_options=FAST).free


def test_a_deep_dive_requotes_at_the_size_and_multisig_the_read_found(monkeypatch):
    api = Api()
    api.script(
        "GET",
        "/api/check/quote",
        (200, _quote("ds00")),
        (200, _quote("ds10")),
    )
    api.script("POST", "/api/check", (200, _result(depth="deep", requestedDepth="deep")))
    # The deep result's report must say deep too.
    deep = _result(depth="deep", requestedDepth="deep")
    deep["report"]["depth"] = "deep"
    api.script("POST", "/api/check", (200, deep))
    account = {
        "balance": 1,
        "owner_permission": {
            "threshold": 2,
            "keys": [
                {"address": ADDRESS, "weight": 1},
                {"address": "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf", "weight": 1},
            ],
        },
    }
    client = _client(monkeypatch, api)
    client.check_wallet(ADDRESS, depth="deep", fetch=_tron_fetch(account), fetch_options=FAST)
    quotes = [e[1] for e in api.log if e[0] == "GET"]
    assert quotes[0] == f"/api/check/quote?depth=deep&size=small&multisig=0&premium=0&identity={IDENTITY}"
    assert quotes[1] == f"/api/check/quote?depth=deep&size=small&multisig=1&premium=0&identity={IDENTITY}"
    # The hold is the second quote's, not the first's.
    assert api.holds[0]["$i"]["owner"]["ref"] == _ref("ds10")


def test_hold_missing_after_a_placed_hold_is_retried_three_times_then_raised(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (409, {"error": "hold_missing", "message": "No hold yet."}))
    client = _client(monkeypatch, api)
    with pytest.raises(HoldRejectedError) as excinfo:
        client.check_wallet(ADDRESS, fetch=_tron_fetch(), fetch_options=FAST)
    assert excinfo.value.retry == "same-ref" and excinfo.value.ref == _ref("bs00")
    assert len([e for e in api.log if e[0] == "POST" and "$tx" not in (e[2] or "")]) == 4
    assert len(api.holds) == 1


def test_a_retry_with_a_ref_posts_first_and_holds_only_if_it_must(monkeypatch):
    api = Api()
    ref = _ref("bs00")
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (409, {"error": "hold_missing"}), (200, _result()))
    client = _client(monkeypatch, api)
    result = client.check_wallet(ADDRESS, ref=ref, fetch=_tron_fetch(), fetch_options=FAST)
    assert result.ref == ref
    assert len(api.holds) == 1
    assert [e[0] for e in api.log] == ["GET", "POST", "POST", "POST"]  # quote, run, hold, run


def test_a_repeat_whose_hold_was_already_settled_falls_through_to_the_stored_answer(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (409, {"error": "hold_missing"}), (200, _result()))
    api.hold_error = "Varnir.Plans: this hold was already settled"
    client = _client(monkeypatch, api)
    assert client.check_wallet(ADDRESS, ref=_ref("bs00"), fetch=_tron_fetch(), fetch_options=FAST).id == CHECK_ID


def test_a_202_is_charge_pending_carrying_the_result(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    api.script("POST", "/api/check", (202, _result(chargePending=True, charged=False)))
    client = _client(monkeypatch, api)
    with pytest.raises(ChargePendingError) as excinfo:
        client.check_wallet(ADDRESS, fetch=_tron_fetch(), fetch_options=FAST)
    assert excinfo.value.id == CHECK_ID and excinfo.value.retry == "same-ref"
    assert excinfo.value.result.charge_pending and excinfo.value.ref == _ref("bs00")


def test_a_ledger_outage_on_the_hold_is_unavailable_and_carries_the_ref(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    client = _client(monkeypatch, api)

    def dead(*_a, **_k):
        raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "no node answered")

    monkeypatch.setattr(client, "_submit", dead)
    with pytest.raises(WalletCheckUnavailableError) as excinfo:
        client.check_wallet(ADDRESS, fetch=_tron_fetch(), fetch_options=FAST)
    assert excinfo.value.server_code == "ledger" and excinfo.value.ref == _ref("bs00")


def test_tron_grid_rate_limits_switch_every_read_to_the_signed_proxy(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote(freeEligible=True)))
    api.script("POST", "/api/check", (200, _result(price=0, charged=False, free=True)))
    proxied: List[str] = []

    def proxy_answer(verb: str, path: str, body: Optional[str]):
        if path.startswith("/api/check/chain/"):
            proxied.append(path)
            doc = {"data": [{"balance": 5}]} if path.split("?")[0].endswith(ADDRESS) else {"data": []}
            return _json(200, doc)
        return api.answer(verb, path, body)

    client = _client(monkeypatch, api)
    monkeypatch.setattr("urllib.request.urlopen", Recorder(proxy_answer).urlopen)
    fetch = _tron_fetch(status=429)
    client.check_wallet(ADDRESS, fetch=fetch, fetch_options={**FAST, "max_retries": 0}, chain="tron-nile")
    assert len(fetch.calls) == 1  # TronGrid was asked once, then never again
    assert proxied and all(p.startswith("/api/check/chain/v1/accounts/") for p in proxied)
    assert all(f"identity={IDENTITY}" in p and "chain=tron-nile" in p for p in proxied)


def test_cancelling_before_the_start_raises_without_a_request(monkeypatch):
    api = Api()
    client = _client(monkeypatch, api)
    event = threading.Event()
    event.set()
    with pytest.raises(CheckCancelledError):
        client.check_wallet(ADDRESS, cancel=event)
    assert api.log == []


def test_cancelling_during_the_read_carries_only_the_callers_ref(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    client = _client(monkeypatch, api)
    event = threading.Event()

    def fetch(url, headers=None):
        event.set()
        return FetchResponse(True, 200, {"data": [{}]})

    with pytest.raises(CheckCancelledError) as excinfo:
        client.check_wallet(ADDRESS, fetch=fetch, fetch_options=FAST, cancel=event)
    assert excinfo.value.ref is None  # a new check: the ref is only the caller's own
    assert api.holds == []


def test_cancelling_once_the_hold_is_placed_carries_the_quotes_ref(monkeypatch):
    api = Api()
    api.script("GET", "/api/check/quote", (200, _quote()))
    client = _client(monkeypatch, api)
    event = threading.Event()

    def progress(event_data):
        if event_data["stage"] == "hold":
            event.set()

    with pytest.raises(CheckCancelledError) as excinfo:
        client.check_wallet(ADDRESS, fetch=_tron_fetch(), fetch_options=FAST, cancel=event, on_progress=progress)
    assert excinfo.value.ref == _ref("bs00")  # resume with check_wallet(ref=...)
    assert len(api.holds) == 1


# -- parsing -------------------------------------------------------------------------------


def test_a_quote_whose_ref_prices_something_else_is_malformed():
    asked = {"depth": "basic", "size": "small", "multisig": False, "premium": False}
    with pytest.raises(WalletCheckUnavailableError) as excinfo:
        parse_quote(_quote("bm00"), asked)
    assert excinfo.value.server_code == "malformed_response"


def test_a_result_about_another_address_is_malformed():
    with pytest.raises(WalletCheckUnavailableError):
        parse_result(_result(), address="TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf")


def test_a_result_that_disagrees_with_its_report_is_malformed():
    with pytest.raises(WalletCheckUnavailableError):
        parse_result(_result(score=71))


def test_check_ref_reads_what_it_prices():
    assert parse_check_ref(_ref("dm11")) == {
        "depth": "deep",
        "size": "medium",
        "multisig": True,
        "premium": True,
        "not_after": 4_070_908_800_000,
    }
    assert parse_check_ref("c1.xx.nope") is None


# -- the TronGrid reader -----------------------------------------------------------------------


def test_tron_addresses():
    assert is_tron_address(ADDRESS)
    assert not is_tron_address(ADDRESS[:-1] + "Z")
    assert not is_tron_address("0x" + "a" * 40)
    assert tron_hex_to_base58("41" + "00" * 20) == "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    assert is_multi_key_account({"owner": {"keys": [1, 2]}, "active": []})
    assert not is_multi_key_account({"owner": {"keys": [1]}, "active": [{"keys": [1]}]})


def test_the_reader_keeps_only_this_addresss_in_window_transfers_and_dedupes():
    now = 1_700_000_000_000
    token = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    other = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf"

    def row(txid: str, ts: int, frm: str = other, to: str = ADDRESS, kind: str = "Transfer") -> Dict[str, Any]:
        return {
            "type": kind,
            "transaction_id": txid.upper() if txid[0] == "a" else txid,
            "block_timestamp": ts,
            "token_info": {"address": token, "symbol": "IGNORE ME"},
            "from": frm,
            "to": to,
            "value": "1000000",
        }

    transfers = [
        row("a" * 64, now - 1000),
        row("a" * 64, now - 1000),  # a duplicate
        row("b" * 64, now - 60 * 86_400_000),  # outside the 30-day window
        row("c" * 64, now - 2000, frm=other, to=other),  # not this address's
        row("d" * 64, now - 3000, kind="Approval"),
    ]

    def fetch(url: str, headers=None) -> FetchResponse:
        if url.endswith(f"/v1/accounts/{ADDRESS}"):
            return FetchResponse(True, 200, {"data": [{"balance": "7", "trc20": [{token: "42"}], "create_time": 1}]})
        if "/transactions/trc20" in url and "max_timestamp" in url:
            return FetchResponse(True, 200, {"data": [{"block_timestamp": now - 90 * 86_400_000}]})
        if "/transactions/trc20" in url:
            return FetchResponse(True, 200, {"data": transfers})
        return FetchResponse(True, 200, {"data": []})

    clock = _Clock(now)
    upload = fetch_tron_upload(ADDRESS, "basic", fetch=fetch, now=clock.now, options=FAST, sleep=clock.sleep)
    assert [t["txid"] for t in upload["transfers"]] == ["a" * 64]
    assert set(upload["transfers"][0]) == {"txid", "ts", "token", "from", "to", "amount"}  # names dropped
    assert upload["account"]["usdt_balance"] == "42" and upload["account"]["balance_sun"] == "7"
    assert upload["account"]["last_before_window"] == now - 90 * 86_400_000
    assert upload["window"] == {"from": now - 30 * 86_400_000, "to": now}
    assert upload["partial"] is False and upload["truncated"] is False
    assert list(upload["counterparties"]) == [other]


def test_the_reader_stops_at_its_budget_and_flags_partial():
    clock = {"t": 1_700_000_000_000}

    def fetch(url: str, headers=None) -> FetchResponse:
        clock["t"] += 30_000  # every read burns past the 20 s Basic budget
        if url.endswith(f"/v1/accounts/{ADDRESS}"):
            return FetchResponse(True, 200, {"data": [{}]})
        return FetchResponse(True, 200, {"data": []})

    upload = fetch_tron_upload(
        ADDRESS, "basic", fetch=fetch, now=lambda: clock["t"], options=FAST, sleep=lambda ms, c: None
    )
    assert upload["partial"] is True


def test_the_reader_never_follows_a_next_link_off_the_tron_grid_host():
    seen: List[str] = []

    def fetch(url: str, headers=None) -> FetchResponse:
        seen.append(url)
        if url.endswith(f"/v1/accounts/{ADDRESS}"):
            return FetchResponse(True, 200, {"data": [{}]})
        if "/transactions/trc20" in url and "max_timestamp" not in url:
            return FetchResponse(True, 200, {"data": [], "meta": {"links": {"next": "https://evil.test/steal"}}})
        return FetchResponse(True, 200, {"data": []})

    clock = _Clock(1_700_000_000_000)
    upload = fetch_tron_upload(ADDRESS, "basic", fetch=fetch, now=clock.now, options=FAST, sleep=clock.sleep)
    assert upload["partial"] is True
    assert not any("evil.test" in u for u in seen)


def test_the_reader_backs_off_on_429_and_halves_its_rate():
    sleeps: List[float] = []
    clock = _Clock(1_700_000_000_000)
    state = {"n": 0}

    def fetch(url: str, headers=None) -> FetchResponse:
        if url.endswith(f"/v1/accounts/{ADDRESS}"):
            state["n"] += 1
            if state["n"] == 1:
                return FetchResponse(False, 429, None)
            return FetchResponse(True, 200, {"data": [{}]})
        return FetchResponse(True, 200, {"data": []})

    fetch_tron_upload(
        ADDRESS,
        "basic",
        fetch=fetch,
        now=clock.now,
        options={**FAST, "backoff_ms": 2_500},
        sleep=lambda ms, c: (sleeps.append(ms), clock.sleep(ms, c)),
    )
    assert state["n"] == 2 and 2_500 in sleeps
