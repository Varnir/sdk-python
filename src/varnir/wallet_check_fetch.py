"""The wallet-check chain reader: reads a TRON address's recent history from
TronGrid, from the SDK host's own IP, keyless, and builds the upload
``POST /api/check`` takes.

Ported from the TypeScript SDK's ``src/wallet-check-fetch.ts`` (spec
the check-wallet design 3, 5.1, 15). It is
a copy of the scanner's browser reader, kept equivalent in what it uploads: the
backend validates the upload strictly and spot-checks it against the chain, so
the readers must agree.

TronGrid's keyless limit held about 1 request a second per IP when measured on
2026-10-23, then a 2-second suspension (and 403s when hammered), so every
request goes through one pacer that never starts more than ``max_rps`` requests
in any second, and 429 / 403 / 5xx answers back off and retry.

Endpoints (all GET): ``/v1/accounts/{a}`` (account, permissions, balances);
``.../transactions/trc20`` (USDT transfers, newest first, paged by
``meta.links.next``, plus the newest transfer before the window);
``.../transactions?only_from=true`` (native transactions sent by the address);
``/v1/accounts/{cp}`` (one level of counterparty accounts).

Token names and symbols are dropped here and never uploaded (they are a
prompt-injection channel). A hard time budget (20 s Basic, 60 s Deep) returns
whatever was read, flagged ``partial``. Abortable (a :class:`threading.Event`).
The fetch, the clock and the sleep are injectable.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.request
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .bitcoin import _base58check_decode

__all__ = [
    "WALLET_CHECK_USDT",
    "TRONGRID_BASE",
    "FetchResponse",
    "DEFAULT_WALLET_CHECK_FETCH_OPTIONS",
    "CheckCancelledError",
    "is_tron_address",
    "tron_hex_to_base58",
    "is_multi_key_account",
    "fetch_tron_upload",
    "default_fetch",
]

#: The USDT contract per chain (Nile's test USDT for drills).
WALLET_CHECK_USDT = {
    "tron": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
    "tron-nile": "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf",
}

TRONGRID_BASE = {
    "tron": "https://api.trongrid.io",
    "tron-nile": "https://nile.trongrid.io",
}

_DAY = 86_400_000
#: The engine's score window (30 days) and how many of its top counterparties
#: are read on both depths.
_SCORE_WINDOW_MS = 30 * _DAY
_SCORE_COUNTERPARTIES = 5

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class CheckCancelledError(Exception):
    """The check was cancelled (the cancel event was set). ``ref`` is the check's
    idempotency key once a quote was issued, else ``None``."""

    def __init__(self, ref: Optional[str] = None) -> None:
        super().__init__("The check was cancelled.")
        self.ref = ref


class _OutOfTime(Exception):
    pass


@dataclass
class FetchResponse:
    """What the reader needs from one GET: whether it was 2xx, the status, and
    the parsed JSON body (``None`` when there is none)."""

    ok: bool
    status: int
    body: Any = None

    def json(self) -> Any:
        return self.body


#: ``fetch(url, headers=None) -> FetchResponse``.
WalletCheckFetch = Callable[..., FetchResponse]


def default_fetch(url: str, headers: Optional[Dict[str, str]] = None) -> FetchResponse:
    """A GET with the standard library. Raises on a network error; a non-2xx
    status is a :class:`FetchResponse` with ``ok=False``."""
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310
            raw = response.read().decode("utf-8")
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            return FetchResponse(True, response.status, body)
    except urllib.error.HTTPError as exc:
        return FetchResponse(False, exc.code, None)


DEFAULT_WALLET_CHECK_FETCH_OPTIONS: Dict[str, Any] = {
    # Hard cap: never more than this many request starts in any second.
    "max_rps": 3,
    # The pace the read starts at (never above max_rps).
    "start_rps": 1,
    # The pace falls to this after rate-limit answers.
    "min_rps": 1,
    # Extra spacing on top of the 1 s window, for network jitter.
    "rps_margin_ms": 50,
    "budget_ms": {"basic": 20_000, "deep": 60_000},
    "window_days": {"basic": 30, "deep": 90},
    "pages": {"basic": {"transfers": 10, "txs": 3}, "deep": {"transfers": 100, "txs": 20}},
    "page_size": 200,
    "max_retries": 3,
    # TronGrid suspends for 2 s; a retry at exactly 2 s was still refused live.
    "backoff_ms": 2_500,
    # Counterparty accounts read, by depth (the 30-day top 5 are always included).
    "counterparties": {"basic": 5, "deep": 20},
    # Top counterparties of the 30-day slice, read on both depths so the score matches.
    "slice_counterparties": _SCORE_COUNTERPARTIES,
}


# -- addresses ---------------------------------------------------------------


def is_tron_address(address: Any) -> bool:
    """True for a well-formed TRON base58check address (``T...``, 34 characters,
    version byte 0x41, valid checksum)."""
    if not isinstance(address, str) or len(address) != 34 or address[0] != "T":
        return False
    try:
        payload = _base58check_decode(address)
    except Exception:
        return False
    return len(payload) == 21 and payload[0] == 0x41


def _base58check_encode(payload: bytes) -> str:
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = _B58[rem] + out
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * zeros + out


def tron_hex_to_base58(hex_address: str) -> str:
    """``41...`` hex (42 chars) to base58check. Raises on malformed hex."""
    if not re.fullmatch(r"41[0-9a-fA-F]{40}", hex_address):
        raise ValueError("not a TRON hex address")
    return _base58check_encode(bytes.fromhex(hex_address.lower()))


def is_multi_key_account(account: Dict[str, Any]) -> bool:
    """True when the account has more than one key on its owner or any active
    permission (the Deep dive signer add-on applies)."""
    owner = account.get("owner")
    return (len(owner["keys"]) if owner else 0) > 1 or any(
        len(p["keys"]) > 1 for p in account.get("active", [])
    )


def _to_tron(value: Any) -> Optional[str]:
    """base58 or 41-hex to base58, or ``None``."""
    if not isinstance(value, str):
        return None
    if is_tron_address(value):
        return value
    if re.fullmatch(r"41[0-9a-fA-F]{40}", value):
        return tron_hex_to_base58(value)
    return None


def _digits(value: Any) -> Optional[str]:
    if _is_safe_int(value) and value >= 0:
        return str(int(value))
    if isinstance(value, str) and re.fullmatch(r"(0|[1-9][0-9]{0,39})", value):
        return value
    return None


def _is_safe_int(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) <= 2**53 - 1
    return isinstance(value, float) and value.is_integer() and abs(value) <= 2**53 - 1


def _is_obj(value: Any) -> bool:
    return isinstance(value, dict)


def _positive_safe_int(value: Any) -> bool:
    return _is_safe_int(value) and value > 0


# -- the reader ----------------------------------------------------------------


def fetch_tron_upload(
    address: str,
    depth: str,
    *,
    fetch: WalletCheckFetch,
    now: Callable[[], int],
    sleep: Optional[Callable[[float, Optional[threading.Event]], None]] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
    cancel: Optional[threading.Event] = None,
    chain: str = "tron",
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Reads ``address``'s history for a ``depth`` check and returns the upload
    (the dict ``POST /api/check`` validates). Raises only when the account itself
    can't be read. ``now`` is a clock in milliseconds; ``sleep(ms, cancel)``
    defaults to a cancellable wait."""
    if not is_tron_address(address):
        raise ValueError("Not a TRON address.")
    opt = {**DEFAULT_WALLET_CHECK_FETCH_OPTIONS, **(options or {})}
    base = TRONGRID_BASE[chain]
    usdt = WALLET_CHECK_USDT[chain]

    def default_sleep(ms: float, event: Optional[threading.Event] = None) -> None:
        if event is not None:
            if event.is_set() or event.wait(ms / 1000):
                raise CheckCancelledError()
        else:
            time.sleep(ms / 1000)

    do_sleep = sleep or default_sleep
    started = now()
    deadline = started + opt["budget_ms"][depth]
    to = started
    from_ts = to - opt["window_days"][depth] * _DAY
    starts: List[float] = []
    requests = 0
    # Starts at start_rps and halves on each 429/403, down to min_rps. A 429
    # costs 2.5 s or more, so starting slow is faster.
    rate = float(min(opt["start_rps"], opt["max_rps"]))
    partial = False
    truncated = False

    def check_abort() -> None:
        if cancel is not None and cancel.is_set():
            raise CheckCancelledError()

    def pace() -> None:
        """Waits until a request may start without breaking max_rps, within the budget."""
        while True:
            check_abort()
            t = now()
            if t >= deadline:
                raise _OutOfTime()
            # Two rules: never max_rps starts in any (1 s + margin) window, and
            # an even gap between starts (bursting tripped the keyless limiter live).
            recent = [s for s in starts if s > t - 1000 - opt["rps_margin_ms"]]
            last = starts[-1] if starts else None
            gap = 1000 / rate + opt["rps_margin_ms"]
            wait_window = (
                0
                if len(recent) < opt["max_rps"]
                else recent[len(recent) - opt["max_rps"]] + 1000 + opt["rps_margin_ms"] - t
            )
            wait_gap = 0 if last is None else last + gap - t
            wait = max(wait_window, wait_gap)
            if wait <= 0:
                starts.append(t)
                return
            if t + wait >= deadline:
                raise _OutOfTime()
            do_sleep(max(1, -(-wait // 1)), cancel)

    def get(url: str, phase: str, page: int) -> Optional[Dict[str, Any]]:
        """One GET with pacing and back-off. ``None`` on a non-retryable failure."""
        nonlocal rate, requests
        attempt = 0
        while True:
            pace()
            status = 0
            body: Any = None
            try:
                res = fetch(url)
                status = res.status
                if res.ok:
                    body = res.json()
            except CheckCancelledError:
                raise
            except Exception:
                if cancel is not None and cancel.is_set():
                    raise CheckCancelledError()
                status = 0  # network error: retry
            requests += 1
            if on_progress:
                on_progress({"phase": phase, "requests": requests, "page": page})
            check_abort()
            if 200 <= status < 300:
                return body if _is_obj(body) else None
            if status in (429, 403):
                rate = max(opt["min_rps"], rate / 2)
            retryable = status == 0 or status in (429, 403) or status >= 500
            if not retryable or attempt >= opt["max_retries"]:
                return None
            wait = opt["backoff_ms"] * 2**attempt
            if now() + wait >= deadline:
                raise _OutOfTime()
            do_sleep(wait, cancel)
            attempt += 1

    def same_host(next_url: Any) -> bool:
        if not isinstance(next_url, str):
            return False
        from urllib.parse import urlsplit

        try:
            a, b = urlsplit(next_url), urlsplit(base)
            return bool(a.scheme and a.netloc) and (a.scheme, a.netloc.lower()) == (b.scheme, b.netloc.lower())
        except ValueError:
            return False

    # 1. The account. Without it nothing can be said, so failure is an error.
    try:
        account_body = get(f"{base}/v1/accounts/{address}", "account", 1)
    except _OutOfTime:
        raise RuntimeError("Couldn't read the account in time.")
    if not account_body or not isinstance(account_body.get("data"), list):
        raise RuntimeError("Couldn't read the account from TronGrid.")
    account = _normalise_account(account_body["data"][0] if account_body["data"] else None, address, usdt)

    transfers: List[Dict[str, Any]] = []
    outgoing: List[Dict[str, Any]] = []
    counterparties: Dict[str, Dict[str, Any]] = {}

    def next_link(body: Dict[str, Any]) -> Any:
        meta = body.get("meta")
        links = meta.get("links") if _is_obj(meta) else None
        return links.get("next") if _is_obj(links) else None

    try:
        # 2. USDT transfers in the window, newest first.
        url: Optional[str] = (
            f"{base}/v1/accounts/{address}/transactions/trc20"
            f"?limit={opt['page_size']}&contract_address={usdt}&min_timestamp={from_ts}"
        )
        seen = set()
        page = 1
        while url:
            if page > opt["pages"][depth]["transfers"]:
                truncated = True
                break
            body = get(url, "transfers", page)
            if not body or not isinstance(body.get("data"), list):
                partial = True
                break
            for row in body["data"]:
                t = _normalise_transfer(row, address, from_ts, to)
                if not t:
                    continue
                key = f"{t['txid']}|{t['token']}|{t['from']}|{t['to']}|{t['amount']}"
                if key in seen:
                    continue
                seen.add(key)
                transfers.append(t)
            link = next_link(body)
            if link is None:
                url = None
            elif same_host(link):
                url = link
            else:
                partial = True
                url = None
            page += 1

        # 3. Lifetime fact: the newest USDT transfer before the window.
        before = get(
            f"{base}/v1/accounts/{address}/transactions/trc20"
            f"?limit=1&contract_address={usdt}&max_timestamp={from_ts - 1}",
            "before-window",
            1,
        )
        if before and isinstance(before.get("data"), list):
            first = before["data"][0] if before["data"] else None
            ts = first.get("block_timestamp") if _is_obj(first) else None
            account["last_before_window"] = ts if _is_safe_int(ts) and ts < from_ts else None
        else:
            partial = True

        # 4. Native transactions sent by the address.
        url = (
            f"{base}/v1/accounts/{address}/transactions"
            f"?only_from=true&limit={opt['page_size']}&min_timestamp={from_ts}"
        )
        seen_tx = set()
        page = 1
        while url:
            if page > opt["pages"][depth]["txs"]:
                truncated = True
                break
            body = get(url, "txs", page)
            if not body or not isinstance(body.get("data"), list):
                partial = True
                break
            for row in body["data"]:
                t = _normalise_tx(row, address, from_ts, to)
                if not t or t["txid"] in seen_tx:
                    continue
                seen_tx.add(t["txid"])
                outgoing.append(t)
            link = next_link(body)
            if link is None:
                url = None
            elif same_host(link):
                url = link
            else:
                partial = True
                url = None
            page += 1

        # 5. One level of counterparty accounts.
        transfers.sort(key=lambda t: -t["ts"])
        for cp in _pick_counterparties(transfers, address, to, depth, opt):
            body = get(f"{base}/v1/accounts/{cp}", "counterparties", 1)
            if not body or not isinstance(body.get("data"), list):
                partial = True
                continue
            a = body["data"][0] if body["data"] else None
            ct = a.get("create_time") if _is_obj(a) else None
            counterparties[cp] = {
                "activated": _is_obj(a),
                "create_time": ct if _is_safe_int(ct) and 0 < ct <= to else None,
            }
    except _OutOfTime:
        partial = True

    transfers.sort(key=lambda t: -t["ts"])
    outgoing.sort(key=lambda t: -t["ts"])
    return {
        "v": 1,
        "chain": chain,
        "address": address,
        "depth": depth,
        "fetched_at": now(),
        "window": {"from": from_ts, "to": to},
        "account": account,
        "transfers": transfers,
        "outgoing_txs": outgoing,
        "counterparties": counterparties,
        "truncated": truncated,
        "partial": partial,
    }


def _top_counterparties(rows: List[Dict[str, Any]], address: str, n: int) -> List[str]:
    """The engine's top-N counterparties by transfer count, ties by address."""
    counts: Dict[str, int] = {}
    for t in rows:
        cp = t["to"] if t["from"] == address else t["from"]
        if cp == address:
            continue
        counts[cp] = counts.get(cp, 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [cp for cp, _ in ordered[:n]]


def _pick_counterparties(
    transfers: List[Dict[str, Any]], address: str, to: int, depth: str, opt: Dict[str, Any]
) -> List[str]:
    """The top counterparties by transfer count: the 30-day slice's top N on both
    depths (so the score's fresh-counterparty input matches), then Deep's top N
    over the whole window. Ties break by address, so the order is stable."""
    slice_from = to - _SCORE_WINDOW_MS
    out = _top_counterparties(
        [t for t in transfers if t["ts"] >= slice_from], address, opt["slice_counterparties"]
    )
    if depth == "deep":
        for cp in _top_counterparties(transfers, address, opt["counterparties"]["deep"]):
            if cp not in out:
                out.append(cp)
    return out[: max(opt["slice_counterparties"], opt["counterparties"][depth])]


def _normalise_permission(value: Any, pid: int) -> Optional[Dict[str, Any]]:
    if not _is_obj(value) or not isinstance(value.get("keys"), list):
        return None
    keys = []
    for k in value["keys"]:
        if not _is_obj(k):
            continue
        key_address = _to_tron(k.get("address"))
        weight = k.get("weight")
        if key_address and _is_safe_int(weight) and weight >= 1:
            keys.append({"address": key_address, "weight": int(weight)})
    threshold = value.get("threshold")
    threshold = int(threshold) if _is_safe_int(threshold) and threshold >= 1 else 1
    real_id = value.get("id")
    real_id = int(real_id) if _is_safe_int(real_id) else pid
    return {"id": real_id, "threshold": threshold, "keys": keys[:5]} if keys else None


def _normalise_account(a: Any, address: str, usdt: str) -> Dict[str, Any]:
    if not _is_obj(a):
        return {
            "activated": False,
            "create_time": None,
            "balance_sun": "0",
            "usdt_balance": "0",
            "owner": None,
            "active": [],
            "last_before_window": None,
        }
    own = {"id": 0, "threshold": 1, "keys": [{"address": address, "weight": 1}]}
    owner = _normalise_permission(a.get("owner_permission"), 0) or own
    active: List[Dict[str, Any]] = []
    if isinstance(a.get("active_permission"), list):
        for i, p in enumerate(a["active_permission"]):
            parsed = _normalise_permission(p, 2 + i)
            if parsed:
                active.append(parsed)
        active = active[:8]
    usdt_balance = "0"
    if isinstance(a.get("trc20"), list):
        for entry in a["trc20"]:
            if _is_obj(entry) and usdt in entry:
                usdt_balance = _digits(entry[usdt]) or "0"
    ct = a.get("create_time")
    return {
        "activated": True,
        "create_time": int(ct) if _positive_safe_int(ct) else None,
        "balance_sun": _digits(a.get("balance")) or "0",
        "usdt_balance": usdt_balance,
        "owner": owner,
        "active": active if active else [{**deepcopy(own), "id": 2}],
        "last_before_window": None,
    }


def _normalise_transfer(row: Any, address: str, from_ts: int, to: int) -> Optional[Dict[str, Any]]:
    if not _is_obj(row) or row.get("type") != "Transfer":
        return None
    txid = row["transaction_id"].lower() if isinstance(row.get("transaction_id"), str) else ""
    ts = row.get("block_timestamp")
    token_info = row.get("token_info")
    token = _to_tron(token_info.get("address")) if _is_obj(token_info) else None
    f = _to_tron(row.get("from"))
    t = _to_tron(row.get("to"))
    amount = _digits(row.get("value"))
    if not re.fullmatch(r"[0-9a-f]{64}", txid) or not _is_safe_int(ts) or ts < from_ts or ts > to:
        return None
    if not token or not f or not t or amount is None or (f != address and t != address):
        return None
    return {"txid": txid, "ts": int(ts), "token": token, "from": f, "to": t, "amount": amount}


def _normalise_tx(row: Any, address: str, from_ts: int, to: int) -> Optional[Dict[str, Any]]:
    if not _is_obj(row) or not _is_obj(row.get("raw_data")) or not isinstance(
        row["raw_data"].get("contract"), list
    ):
        return None
    contracts = row["raw_data"]["contract"]
    c = contracts[0] if contracts else None
    if not _is_obj(c) or not isinstance(c.get("type"), str) or not re.fullmatch(r"[A-Za-z]{1,64}", c["type"]):
        return None
    parameter = c.get("parameter")
    value = parameter.get("value") if _is_obj(parameter) and _is_obj(parameter.get("value")) else {}
    txid = row["txID"].lower() if isinstance(row.get("txID"), str) else ""
    ts = row.get("block_timestamp")
    if not re.fullmatch(r"[0-9a-f]{64}", txid) or not _is_safe_int(ts) or ts < from_ts or ts > to:
        return None
    if _to_tron(value.get("owner_address")) != address:
        return None
    if c["type"] == "TransferContract":
        dest = _to_tron(value.get("to_address"))
    elif c["type"] == "TriggerSmartContract":
        dest = _to_tron(value.get("contract_address"))
    else:
        dest = None
    signatures: List[str] = []
    if isinstance(row.get("signature"), list):
        signatures = [
            s.lower()
            for s in row["signature"]
            if isinstance(s, str) and re.fullmatch(r"[0-9a-fA-F]{130}", s)
        ][:5]
    ret_list = row.get("ret")
    ret = ret_list[0].get("contractRet") if isinstance(ret_list, list) and ret_list and _is_obj(ret_list[0]) else None
    return {
        "txid": txid,
        "ts": int(ts),
        "type": c["type"],
        "from": address,
        "to": dest,
        "amount_sun": _digits(value.get("amount")) if c["type"] == "TransferContract" else None,
        "ok": ret == "SUCCESS",
        "signatures": signatures,
    }
