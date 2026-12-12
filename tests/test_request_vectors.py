"""Every request this SDK sends, against the TypeScript reference's recording.

``tests/vectors/requests.json`` is generated FROM ``@varnir/chain-client`` by
``generate-requests.ts``: it stubs ``fetch``, calls every client method, and
writes down what came out (verb, which base, path, body, header names). This
drives the SAME call for each recorded method through this SDK, over a fake
``urllib.request.urlopen`` that answers the way the recorder did (a few reads
scripted per method, everything else refused), and compares the request list
method by method. The recorder deduplicates identical requests within a method,
so this does too.

**The guard.** ``test_every_recorded_method_is_driven`` fails when
``requests.json`` records a method that nothing here drives and that is not in
``UNPORTED`` with a reason - and fails on a STALE entry too: a method listed in
``UNPORTED`` that is in fact driven or no longer recorded, or a driver for a
method that is no longer recorded. So a new method added to the reference
cannot go unported without somebody saying so in this file.

Not byte-for-byte on header VALUES (they carry signatures and timestamps), and
the gateway-side header set is not compared (the SDK adds ``user-agent`` and
``accept`` that the recorder's ``fetch`` stub never saw); the signed API
requests' header NAMES are.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from varnir.client import VarnirClient
from varnir.config import network_config
from varnir import _orders
from varnir._api import KeyPairHex
from varnir._orders import OrderLeg, SignedOrder, SwapLeg
from varnir._keys import AddKeyOptions, AssetRule, SpendPolicy
from varnir.keys import on_wire_public_key
from varnir.signing import public_key_for_private_key

#: Tells conftest.py this module fakes the transport itself and wants the real
#: order-book read path.
TRANSPORT_FAKED = True

VECTORS = json.loads((Path(__file__).parent / "vectors" / "requests.json").read_text())

IDENTITY = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
OTHER = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1"
PRIVATE_KEY = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc"
PUBKEY = "0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc"
CHAIN = "niles"
EXTERNAL_ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
VARNIR_ADDRESS = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
VARNIR_WALLET = "WALLETSTREAM1"
SPEED_METHOD = "send.toExternalAddress.speed"
SPEED_UMID = "c0ffee".ljust(64, "0")
HELD_TRANSFER_METHOD = "confirmTransfer.heldTransfer"
HELD_TRANSFER_PROPOSAL = "PROPXFER"
HELD_TRANSFER_DOC = {
    "requiresTreasury": True,
    "umid": "UMIDRAISE",
    "entry": "transfer",
    "request": {"$stream": IDENTITY, "network": "TRX-NILE", "token": "#native", "amount": "1500000"},
    "recipient": {"stream": OTHER, "wallet": VARNIR_WALLET, "toAddress": VARNIR_ADDRESS},
    "proposedBy": "f" * 64,
    "expiresAt": "2099-01-01T00:00:00.000Z",
}
ORDER_PROPOSAL = "PROPORDER"
ORDER_PROPOSAL_METHODS = ("approveOrder", "voidOrderProposal")
ORDER_PROPOSAL_DOC = {
    "kind": "swap-order",
    "umid": "UMIDPROPOSE",
    "identity": IDENTITY,
    "order": {
        "maker": IDENTITY,
        "give": {"network": "TRX-NILE", "token": "#native", "amount": "1500000"},
        "want": {"network": "TRX-NILE", "token": "#native", "amount": "1500000"},
        "expire": 1800000000000,
        "salt": "aa",
    },
    "sig": "SIG",
    "orderHash": "ORDERHASH",
    "proposedBy": "f" * 64,
    "at": "2026-10-02T12:00:00.000Z",
    "expiresAt": "2099-01-01T00:00:00.000Z",
    "confirmations": {},
}
OWNER_WIRE = on_wire_public_key(public_key_for_private_key(PRIVATE_KEY))
OWNER_META = {"authorities": [{"public": OWNER_WIRE, "type": "secp256k1", "stake": 100, "label": "owner"}]}
TREASURY_META = {"authorities": [{"public": OWNER_WIRE, "type": "secp256k1", "stake": 80, "label": "treasury"}]}
HOLD_L1, HOLD_L2 = "HOLDL1", "HOLDL2"
HOLD_UNTIL = "2099-01-01T00:00:00.000Z"
HOLD_L1_DOC = {
    "toAddress": EXTERNAL_ADDRESS,
    "wallet": VARNIR_WALLET,
    "hold": {"id": HOLD_L1, "kind": "l1", "reason": "new-address", "state": "held", "until": HOLD_UNTIL, "failedAttempts": 1},
}
HOLD_L2_DOC = {
    "to": OTHER,
    "hold": {"id": HOLD_L2, "kind": "l2", "reason": "new-address", "state": "held", "until": HOLD_UNTIL, "failedAttempts": 0},
}
HOLD_CODE = "abcd-efgh-jkmn-pqrs"
TENANTS_CONTRACT = "d" * 64
TENANT_MASTER = "e" * 64
API_PRIVATE_KEY = "0x" + "11" * 32
API_PUBKEY = public_key_for_private_key(API_PRIVATE_KEY)
OWN_PUBKEY = public_key_for_private_key(PRIVATE_KEY)
CHECK_ID = "0123456789abcdef0123456789abcdef"
META_PATH = f"/console/stream/{IDENTITY}%3Astream"
STATE_PATH = f"/console/stream/{IDENTITY}"

SCRIPTED_READS: Dict[str, Dict[str, Any]] = {
    "speedUpTransfer.l1": {META_PATH: OWNER_META, STATE_PATH: {"restrictions": {}}, f"/console/stream/{HOLD_L1}": HOLD_L1_DOC},
    "speedUpTransfer.l2": {META_PATH: OWNER_META, STATE_PATH: {"restrictions": {}}, f"/console/stream/{HOLD_L2}": HOLD_L2_DOC},
    "cancelHeldTransfer": {f"/console/stream/{HOLD_L1}": HOLD_L1_DOC},
    "setWithdrawalHold.off": {META_PATH: OWNER_META, STATE_PATH: {"restrictions": {}}},
}

#: Methods in requests.json that this port does not drive, with the reason. EMPTY
#: is the goal; an entry that is driven, or no longer recorded, fails the guard.
UNPORTED: Dict[str, str] = {}


# -- the fake transport ---------------------------------------------------------


class _Response:
    def __init__(self, status: int, text: str, headers: Optional[Dict[str, str]] = None) -> None:
        self.status = status
        self._text = text
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        return False

    def read(self, *_args: Any) -> bytes:
        return self._text.encode("utf-8")


class Recorder:
    """``urllib.request.urlopen``, faked: records every request and answers from
    ``answer(verb, path, body_text) -> (status, text, headers) | None`` (None is a
    dead gateway)."""

    def __init__(self, answer: Callable[[str, str, Optional[str]], Optional[Tuple[int, str, Dict[str, str]]]]):
        self.answer = answer
        self.entries: List[Dict[str, Any]] = []

    def urlopen(self, request: Any, data: Any = None, timeout: Any = None) -> _Response:
        if isinstance(request, str):
            url, verb, raw_body, header_names = request, "GET", None, []
        else:
            url = request.full_url
            verb = request.get_method()
            raw_body = request.data.decode("utf-8") if request.data is not None else None
            header_names = sorted(k.lower() for k, _ in request.header_items())
        parts = urllib.parse.urlsplit(url)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        self.entries.append(
            {"verb": verb, "path": path, "body": raw_body, "headers": header_names, "raw_headers": dict(request.header_items()) if not isinstance(request, str) else {}}
        )
        reply = self.answer(verb, path, raw_body)
        if reply is None:
            raise urllib.error.URLError("connect ECONNREFUSED (scripted dead host)")
        status, text, headers = reply
        if status >= 400:
            message = Message()
            for key, value in (headers or {}).items():
                message[key] = value
            import io

            raise urllib.error.HTTPError(url, status, "scripted", message, io.BytesIO(text.encode("utf-8")))
        return _Response(status, text, headers)


def _substitute(text: str) -> str:
    return text.replace(IDENTITY, "{identity}").replace(OTHER, "{other}")


def _normalise(value: Any, key: Optional[str] = None, *, orders: bool = True) -> Any:
    if key == "$sigs" and isinstance(value, dict):
        return {k: "{sig}" for k in value}
    if key == "$expire":
        return "{expire}"
    if orders:
        if key in ("expire", "expireMs"):
            return "{expire}"
        if key == "salt":
            return "{salt}"
        if key == "sig":
            return "{sig}"
        if key == "orderHash":
            return "{orderHash}"
    if isinstance(value, list):
        return [_normalise(v, orders=orders) for v in value]
    if isinstance(value, dict):
        return {k: _normalise(v, k, orders=orders) for k, v in value.items()}
    return value


def _json(status: int, doc: Any) -> Tuple[int, str, Dict[str, str]]:
    return status, json.dumps(doc), {"content-type": "application/json"}


class Ctx:
    """The clients the drivers use, and the label of the method being recorded."""

    def __init__(self) -> None:
        self.current = ""
        base = network_config("testnet")
        self.client = VarnirClient(identity=IDENTITY, private_key=PRIVATE_KEY)
        self.tenant_client = VarnirClient(
            identity=IDENTITY,
            private_key=PRIVATE_KEY,
            config=network_config("testnet", contracts={"tenants": TENANTS_CONTRACT}),
        )
        self.key_client = VarnirClient(identity=IDENTITY, private_key=PRIVATE_KEY)
        self.config = base
        self.signed: Optional[SignedOrder] = None
        self.swap: Any = None


def _recorder_answer(ctx: Ctx) -> Callable[[str, str, Optional[str]], Optional[Tuple[int, str, Dict[str, str]]]]:
    """Answers the way generate-requests.ts's fetch stub does: a handful of reads
    (the address lookup, a withdrawal, the proposals) scripted, everything else
    refused."""

    def answer(verb: str, path: str, body: Optional[str]) -> Optional[Tuple[int, str, Dict[str, str]]]:
        url_path = path.split("?")[0]
        if url_path.startswith("/wallets/by-address/"):
            if url_path.endswith(f"/{VARNIR_ADDRESS}"):
                return _json(200, {"id": VARNIR_WALLET, "owner": OTHER})
            return _json(404, {"error": "not found"})
        if ctx.current == SPEED_METHOD and body and "$tx" in body:
            return _json(200, {"$umid": SPEED_UMID, "$summary": {"commit": 1}, "$streams": {"new": [], "updated": []}})
        if ctx.current == HELD_TRANSFER_METHOD and verb == "GET":
            if url_path == f"/console/stream/{HELD_TRANSFER_PROPOSAL}":
                return _json(200, HELD_TRANSFER_DOC)
            if path == META_PATH:
                return _json(200, TREASURY_META)
            if path == STATE_PATH:
                return _json(200, {"restrictions": {}})
        if ctx.current in ORDER_PROPOSAL_METHODS and verb == "GET":
            if url_path == f"/console/stream/{ORDER_PROPOSAL}":
                return _json(200, ORDER_PROPOSAL_DOC)
            if path == META_PATH:
                return _json(200, TREASURY_META)
            if path == STATE_PATH:
                return _json(200, {"restrictions": {}})
        scripted = SCRIPTED_READS.get(ctx.current)
        if scripted and verb == "GET" and path in scripted:
            return _json(200, scripted[path])
        return None  # the recorder throws 'recorded'

    return answer


# -- the drivers: one call per recorded method ---------------------------------


def _drivers(ctx: Ctx) -> Dict[str, Callable[[], Any]]:
    c = ctx.client
    leg = OrderLeg(chain=CHAIN, amount="1.5")
    expire = 1800000000000
    swap_leg = SwapLeg(identity=IDENTITY, chain=CHAIN, amount="1.5")
    policy = SpendPolicy(
        version=1,
        co_sign_over="5000000",
        rules={"TRX-NILE:#native": AssetRule(per_tx_max="1000000", period_cap="9000000", window_ms=86400000)},
        recipients=[OTHER],
        assets_allowlisted=True,
    )

    def create_order() -> Any:
        ctx.signed = c.create_order(give=leg, want=leg, expire_ms=expire)
        return ctx.signed

    def counter() -> SignedOrder:
        assert ctx.signed is not None
        return SignedOrder({**ctx.signed.order, "maker": OTHER}, ctx.signed.sig, ctx.signed.order_hash)

    def build_swap() -> Any:
        ctx.swap = c.build_swap(maker=swap_leg, taker=SwapLeg(identity=OTHER, chain=CHAIN, amount="1.5"))
        return ctx.swap

    def use_api_key_client() -> VarnirClient:
        ctx.key_client.use_api_key(KeyPairHex(API_PRIVATE_KEY, API_PUBKEY))
        return ctx.key_client

    def use_own_key_client() -> VarnirClient:
        ctx.key_client.use_own_key()
        return ctx.key_client

    return {
        "getIdentityStream": lambda: c.get_identity_stream(),
        "identityExists": lambda: c.identity_exists(),
        "listTokens": lambda: c.list_tokens(),
        "getToken": lambda: c.get_token("TRX-NILE", "0xabc"),
        "listTransactions": lambda: c.list_transactions(),
        "getTransfer": lambda: c.get_transfer("UMID123"),
        "getTransferProposal": lambda: c.get_transfer_proposal("PROP123"),
        "listPendingApprovals": lambda: c.list_pending_approvals(),
        "listLedgerKeys": lambda: c.list_ledger_keys(),
        "getOrderBook": lambda: c.get_order_book(),
        "getDeposit": lambda: c.get_deposit(CHAIN, "TXHASH123"),
        "getBalances": lambda: c.get_balances(),
        "listWallets": lambda: c.list_wallets(),
        "getWallet": lambda: c.get_wallet(CHAIN),
        "getWalletL1Balances": lambda: c.get_wallet_l1_balances(CHAIN),
        "listInvoices": lambda: c.list_invoices(),
        "getInvoice": lambda: c.get_invoice("INV123"),
        "getWebhookSettings": lambda: c.get_webhook_settings(),
        "send.toIdentity": lambda: c.send(chain=CHAIN, to=OTHER, amount="1.5"),
        "send.toExternalAddress": lambda: c.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1.5"),
        "send.toVarnirAddress": lambda: c.send(chain=CHAIN, to=VARNIR_ADDRESS, amount="1.5"),
        "send.settlementL1": lambda: c.send(chain=CHAIN, to=VARNIR_ADDRESS, amount="1.5", settlement="l1"),
        "transferOnLedger": lambda: c.transfer_on_ledger(to_identity=OTHER, chain=CHAIN, amount="1.5"),
        "send.toIdentity.ref": lambda: c.send(chain=CHAIN, to=OTHER, amount="1.5", ref="inv-42"),
        "send.toIdentity.repeat": lambda: c.send(chain=CHAIN, to=OTHER, amount="1.5", ref="inv-42", repeat=True),
        "send.toExternalAddress.ref": lambda: c.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1.5", ref="inv-42"),
        SPEED_METHOD: lambda: c.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1.5", speed="instant"),
        "transferOnLedger.ref": lambda: c.transfer_on_ledger(to_identity=OTHER, chain=CHAIN, amount="1.5", ref="inv-42"),
        "addKey": lambda: c.add_key(AddKeyOptions(public_key=PUBKEY, role="proposer")),
        "removeKey": lambda: c.remove_key(PUBKEY),
        "setApprovalThreshold": lambda: c.set_approval_threshold("1000000"),
        "confirmTransfer": lambda: c.confirm_transfer("PROP123"),
        HELD_TRANSFER_METHOD: lambda: c.confirm_transfer(HELD_TRANSFER_PROPOSAL),
        "voidTransfer": lambda: c.void_transfer("PROP123"),
        "createWallet": lambda: c.create_wallet(CHAIN),
        "createOrder": create_order,
        "postOrder": lambda: c.post_order(ctx.signed),
        "fillOrder": lambda: c.fill_order(counter()),
        "matchOrders": lambda: c.match_orders(ctx.signed, counter()),
        "marketOrder": lambda: c.market_order(give=leg, want_network="TRX-NILE"),
        "cancelOrder": lambda: c.cancel_order("HASH1"),
        "pruneOrder": lambda: c.prune_order("HASH1"),
        "getOrderProposal": lambda: c.get_order_proposal(ORDER_PROPOSAL),
        "listPendingOrderApprovals": lambda: c.list_pending_order_approvals(),
        "proposeOrder": lambda: c.propose_order(give=leg, want=leg, expire_ms=expire),
        "approveOrder": lambda: c.approve_order(ORDER_PROPOSAL),
        "voidOrderProposal": lambda: c.void_order_proposal(ORDER_PROPOSAL),
        "releaseOrderHold": lambda: c.release_order_hold("HASH1"),
        "placeOrder": lambda: c.place_order(give=leg, want=leg, expire_ms=expire),
        "buildSwap": build_swap,
        "submitSwap": lambda: c.submit_swap(c.sign_swap(ctx.swap)),
        "createInvoice": lambda: c.create_scanner_invoice(wallet_ids=[EXTERNAL_ADDRESS], name="Invoice 1", amount="1.5"),
        "setWebhookUrl": lambda: c.set_webhook_url("https://example.test/hook"),
        "deleteWebhookUrl": lambda: c.delete_webhook_url(),
        "getTransferHold": lambda: c.get_transfer_hold(HOLD_L1),
        "getWithdrawalHoldSetting": lambda: c.get_withdrawal_hold_setting(),
        "speedUpTransfer.l1": lambda: c.speed_up_transfer(HOLD_L1, HOLD_CODE),
        "speedUpTransfer.l2": lambda: c.speed_up_transfer(HOLD_L2, HOLD_CODE),
        "cancelHeldTransfer": lambda: c.cancel_held_transfer(HOLD_L1),
        "setWithdrawalHold.on": lambda: c.set_withdrawal_hold(True),
        "setWithdrawalHold.off": lambda: c.set_withdrawal_hold(False),
        "learnKnownAddresses": lambda: c.learn_known_addresses(
            ["AA" * 32, "bb" * 32, "aa" * 32], ledger_transfer_umids=["cc" * 32]
        ),
        "learnKnownAddresses.signOnly": lambda: c.learn_known_addresses(["bb" * 32]),
        "quoteWalletCheck": lambda: c.quote_wallet_check(),
        "quoteWalletCheck.deep": lambda: c.quote_wallet_check(depth="deep", size="medium", multisig=True, premium=True),
        "listWalletChecks": lambda: c.list_wallet_checks(),
        "listWalletChecks.cursor": lambda: c.list_wallet_checks(limit=5, cursor=f"1700000000000.{CHECK_ID}"),
        "getWalletCheck": lambda: c.get_wallet_check(CHECK_ID),
        "shareWalletCheck": lambda: c.share_wallet_check(CHECK_ID),
        "revokeWalletCheckShare": lambda: c.revoke_wallet_check_share(CHECK_ID),
        "checkWallet": lambda: c.check_wallet(EXTERNAL_ADDRESS),
        "leaveTenant": lambda: ctx.tenant_client.leave_tenant(),
        "leaveTenant.tenantId": lambda: ctx.tenant_client.leave_tenant(tenant_id=TENANT_MASTER),
        "addKey.offledger": lambda: c.add_key(
            AddKeyOptions(public_key=PUBKEY, role="offledger", scopes=["invoices:create", "webhooks:manage"])
        ),
        "addKey.offledger.noScopes": lambda: c.add_key(AddKeyOptions(public_key=PUBKEY, role="offledger")),
        "addKey.proposer.policy": lambda: c.add_key(AddKeyOptions(public_key=PUBKEY, role="proposer", policy=policy)),
        "addKey.verifier": lambda: c.add_key(AddKeyOptions(public_key=PUBKEY, role="verifier")),
        "addKey.dual.perAsset": lambda: c.add_key(
            AddKeyOptions(public_key=PUBKEY, role="dual", approval_thresholds={"TRX-NILE.#native": "0"})
        ),
        "addKey.readonly.scopes": lambda: c.add_key(
            AddKeyOptions(public_key=PUBKEY, role="readonly", scopes=["webhooks:manage"], type="secp256k1")
        ),
        "useApiKey.setWebhookUrl": lambda: use_api_key_client().set_webhook_url("https://example.test/hook"),
        "useApiKey.quoteWalletCheck": lambda: ctx.key_client.quote_wallet_check(),
        "useOwnKey.setWebhookUrl": lambda: use_own_key_client().set_webhook_url("https://example.test/hook"),
    }


def _route_node_reads(monkeypatch) -> None:
    """Node reads (an on-ledger transfer's own-stream read, tag-free fees B7) through ``urllib.request.urlopen``, so
    the recorder answers and records them as the reference's fetch stub does."""
    import urllib.request

    from varnir import transport

    def through_urlopen(url, *, body, timeout):
        headers = {"user-agent": transport.USER_AGENT, "accept": "application/json"}
        if body is not None:
            headers["content-type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.read().decode("utf-8")

    monkeypatch.setattr(transport, "_request", through_urlopen)


def _record_all(monkeypatch) -> Dict[str, List[Dict[str, Any]]]:
    ctx = Ctx()
    recorder = Recorder(_recorder_answer(ctx))
    monkeypatch.setattr("urllib.request.urlopen", recorder.urlopen)
    _route_node_reads(monkeypatch)
    monkeypatch.setattr(VarnirClient, "_withdrawal_speed_retry_delay", 0)
    monkeypatch.setattr(VarnirClient, "_created_stream_retry_delays", (0, 0, 0, 0, 0))
    monkeypatch.setattr(VarnirClient, "_new_wallet_invoice_retry_delay", 0, raising=False)
    drivers = _drivers(ctx)
    seen: Dict[str, List[Dict[str, Any]]] = {}
    for method, call in drivers.items():
        ctx.current = method
        before = len(recorder.entries)
        try:
            call()
        except Exception:
            pass  # expected: the recorder refuses what it does not script
        keys: set = set()
        out: List[Dict[str, Any]] = []
        for entry in recorder.entries[before:]:
            path = _substitute(entry["path"])
            is_api = path.startswith("/api/")
            body = None
            if entry["body"] is not None:
                raw = _substitute(entry["body"])
                try:
                    body = _normalise(json.loads(raw))
                except ValueError:
                    body = raw
            shaped: Dict[str, Any] = {
                "verb": entry["verb"],
                "base": "api" if is_api else "gateway",
                "path": path,
            }
            if body is not None:
                shaped["body"] = body
            if is_api:
                shaped["headers"] = entry["headers"]
                if method.startswith(("useApiKey.", "useOwnKey.")):
                    key = entry["raw_headers"].get("X-varnir-api-key")
                    shaped["apiKeyHeader"] = (
                        "{ownKey}" if key == OWN_PUBKEY else "{apiKey}" if key == API_PUBKEY else key
                    )
            dedup = json.dumps(shaped, sort_keys=True)
            if dedup in keys:
                continue
            keys.add(dedup)
            out.append(shaped)
        seen[method] = out
    return seen


def _recorded_by_method() -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for r in VECTORS["requests"]:
        out.setdefault(r["method"], []).append(r)
    return out


RECORDED = _recorded_by_method()


def _expected(entry: Dict[str, Any]) -> Dict[str, Any]:
    shaped = {"verb": entry["verb"], "base": entry["base"], "path": entry["path"]}
    if "body" in entry:
        shaped["body"] = entry["body"]
    if entry["base"] == "api":
        shaped["headers"] = sorted(h.lower() for h in entry.get("headers", []))
        if "apiKeyHeader" in entry:
            shaped["apiKeyHeader"] = entry["apiKeyHeader"]
    return shaped


@pytest.fixture(scope="module")
def recorded_here():
    mp = pytest.MonkeyPatch()
    try:
        yield _record_all(mp)
    finally:
        mp.undo()


def test_every_recorded_method_is_driven(recorded_here):
    """The guard: a recorded method neither driven nor named in UNPORTED fails;
    so does a STALE entry (listed as unported but driven or no longer recorded, or
    a driver for a method no longer recorded)."""
    recorded = set(RECORDED)
    driven = set(recorded_here)
    unported = set(UNPORTED)
    missing = sorted(recorded - driven - unported)
    assert not missing, f"recorded in requests.json but neither driven nor listed in UNPORTED: {missing}"
    stale_unported = sorted(unported & driven) + sorted(unported - recorded)
    assert not stale_unported, f"UNPORTED entries that are driven or no longer recorded: {stale_unported}"
    stale_drivers = sorted(driven - recorded)
    assert not stale_drivers, f"drivers for methods requests.json no longer records: {stale_drivers}"
    assert all(UNPORTED[m] for m in UNPORTED), "every UNPORTED entry needs a reason"


@pytest.mark.parametrize("method", sorted(set(RECORDED) - set(UNPORTED)))
def test_every_method_sends_what_the_reference_sent(method, recorded_here):
    expected = [_expected(e) for e in RECORDED[method]]
    got = recorded_here[method]
    assert got == expected
