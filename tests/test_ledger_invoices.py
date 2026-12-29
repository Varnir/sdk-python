"""Invoices on the ledger: ``create_invoice`` / ``cancel_invoice``.

The ledger, the gateways and the scanner are faked at the SDK's seams:
``varnir.client.send_to_any_node`` (what the ledger is sent),
``_read_agreed_streams`` (the ledger reads), ``list_wallets`` / ``create_wallet``
and ``_api_signed`` (the scanner). Signing is real.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List

import pytest

from varnir.client import VarnirClient
from varnir.config import network_config
from varnir.networks import chain_config
from varnir.errors import VarnirError, VarnirErrorCode, classify_rejection_message
from varnir.invoices import invoice_id_of, invoice_index_key
from varnir.transport import LedgerRejection
from varnir._wallets import VarnirWallet

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
W1 = "a1" * 32
W2 = "b2" * 32
W3 = "c3" * 32
INVOICES = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e"
USDT = "9b28202c90af764ffa36279857a6d7cd928bb06c"
TBNB_USDT = "4ea636f3ba863577dcced852b749f618951f2cca"
AMOY_USDC = "41e94eb019c0762f9bfcf9fb1e58725bfb0e7582"


class Env:
    """The fake world one test runs in."""

    def __init__(self, client: VarnirClient) -> None:
        self.client = client
        self.sent: List[Dict[str, Any]] = []
        self.refusals: List[str] = []  # one ledger refusal per submit, then commit
        self.streams: Dict[str, Dict[str, Any]] = {}
        self.wallets: List[VarnirWallet] = []
        self.claimed: List[str] = []
        self.api: List[Dict[str, Any]] = []
        self.api_refusals: List[str] = []
        self.api_response: Dict[str, Any] = {"id": "x", "url": "/pay/x"}
        #: Commit the create (recorded in the wallet and as an invoice stream) and
        #: then fail the call at the transport level: the reply was lost.
        self.lose_reply = 0
        #: The refusal comes with an earlier node's transport failure (after_transport_failure).
        self.refusals_after_transport_failure = False
        self.no_umid = False
        self.reads: List[str] = []
        #: Commit the create, then refuse it with this message (another node's answer
        #: to our own committed transaction); `commit_then_after` marks the refusal as
        #: following a transport failure.
        self.commit_then: Any = None
        self.commit_then_after = False
        #: Wallet streams that cannot be read from now on (ids).
        self.unreadable: set = set()
        #: A claimed wallet is not in list_wallets yet (the wallet index is asynchronous).
        self.list_lag = False
        #: Reads of these wallet ids return the document WITHOUT its owner this many more times (a node
        #: that has not applied the AssignOwner yet).
        self.lag_owner: Dict[str, int] = {}
        self.read_kwargs: List[Dict[str, Any]] = []
        self.claim_ids = [W3, "c4" * 32, "c5" * 32]
        #: The umid of every committed transaction, in order: sha256 of the serialised ``$tx`` as
        #: sent (the rule at network build 51103 or more).
        self.committed: List[str] = []
        #: The entry label of every submit (``None``: any node).
        self.labels: List[Any] = []
        #: Called with the ``$tx`` of the next submit, before it is judged (once).
        self.before_submit: Any = None

    def umid(self, n: int) -> str:
        """The umid of the n-th committed transaction (1-based)."""
        return self.committed[n - 1]


def wallet(wid: str, chain: str = "niles", key_method: str = "standard") -> VarnirWallet:
    return VarnirWallet(id=wid, address=f"addr-{wid[:2]}", chain=chain, symbol="TRX", key_method=key_method)


def wallet_doc(wid: str, **extra: Any) -> Dict[str, Any]:
    return {"owner": ID, "network": "niles", "address": f"addr-{wid[:2]}", **extra}


@pytest.fixture
def env(monkeypatch) -> Env:
    client = VarnirClient(
        identity=ID, private_key=KEY, config=network_config("testnet")
    )
    e = Env(client)
    counter = {"n": 0}

    def _commit(tx: Dict[str, Any], umid: str) -> None:
        """What the ledger does with a committed create: the wallet's open entry and the invoice stream."""
        if tx.get("$entry") != "create":
            return
        wid = tx["$o"]["wallet"]["$stream"]
        inv = tx["$i"]["owner"]["invoice"]
        iid = invoice_id_of(umid)
        wdoc = e.streams.setdefault(wid, wallet_doc(wid))
        wdoc.setdefault("openInvoices", {})[invoice_index_key(inv["network"], inv["token"], inv["amount"])] = {
            "invoiceId": iid, "expires": inv["expires"],
        }
        e.streams[iid] = {
            "kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": wid, "umid": umid, **inv,
        }

    def _enforce(tx: Dict[str, Any]) -> None:
        """The contract's own refusals, so a test cannot sign what the ledger would refuse."""
        if tx.get("$entry") != "create":
            return
        wid = tx["$o"]["wallet"]["$stream"]
        inv = tx["$i"]["owner"]["invoice"]
        now = int(time.time() * 1000)
        open_ = {k: v for k, v in (e.streams.get(wid) or {}).get("openInvoices", {}).items() if v["expires"] > now}
        if invoice_index_key(inv["network"], inv["token"], inv["amount"]) in open_:
            nxt = int(inv["amount"]) + 1
            while invoice_index_key(inv["network"], inv["token"], str(nxt)) in open_:
                nxt += 1
            message = f"Invoices - INVOICE_AMOUNT_TAKEN {nxt}: an open invoice on this wallet already asks for {inv['amount']}"
            raise VarnirError(classify_rejection_message(message), message)
        if len(open_) >= 20:
            message = "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices"
            raise VarnirError(classify_rejection_message(message), message)

    def _submit(_nodes, body, **_kw):
        e.sent.append(json.loads(body))
        if e.before_submit is not None:
            hook, e.before_submit = e.before_submit, None
            hook(e.sent[-1]["$tx"])
        if e.refusals:
            message = e.refusals.pop(0)
            if e.refusals_after_transport_failure:
                raise LedgerRejection(message, after_transport_failure=True)
            raise VarnirError(classify_rejection_message(message), message)
        # The engine's own duplicate check comes before any contract runs: the same signed $tx
        # again is refused. The umid is sha256 of the $tx exactly as it was sent.
        tx_bytes = json.dumps(e.sent[-1]["$tx"], separators=(",", ":"), ensure_ascii=False)
        umid = hashlib.sha256(tx_bytes.encode("utf-8")).hexdigest()
        if umid in e.committed:
            message = f"Transaction Exists : {umid}"
            raise VarnirError(classify_rejection_message(message), message)
        _enforce(e.sent[-1]["$tx"])
        counter["n"] += 1
        e.committed.append(umid)
        _commit(e.sent[-1]["$tx"], umid)
        if e.commit_then:
            message, e.commit_then = e.commit_then, None
            if e.commit_then_after:
                raise LedgerRejection(message, after_transport_failure=True)
            raise VarnirError(classify_rejection_message(message), message)
        if e.lose_reply:
            e.lose_reply -= 1
            raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "no node answered")
        if e.no_umid:
            return {"$summary": {"vote": 3, "commit": 1}}
        return {"$umid": umid, "$summary": {"vote": 3, "commit": 1}, "$streams": {"new": []}}

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)

    def _submit_labelled(nodes, body, *, label, **kw):
        e.labels.append(label)
        return _submit(nodes, body, **kw)

    monkeypatch.setattr("varnir.client.send_to_stream_node", _submit_labelled)
    def _read(ids, **kw):
        e.reads.extend(ids)
        e.read_kwargs.append(kw)
        for i in ids:
            if e.lag_owner.get(i, 0) > 0 and isinstance(e.streams.get(i), dict):
                e.lag_owner[i] -= 1
                import copy as _c

                lagged = _c.deepcopy(e.streams[i])
                lagged.pop("owner", None)
                out = {x: (_c.deepcopy(e.streams.get(x)), "") for x in ids if x != i}  # (only wallets lag)
                out[i] = (lagged, "")
                return out
        # A fresh copy each time, as a read is: a held reference never sees later commits.
        import copy

        def one(i):
            if i in e.unreadable:
                return (None, "no quorum of nodes answered")
            if i not in e.streams:
                return (None, "not found on 1 agreeing nodes")
            return (copy.deepcopy(e.streams[i]), "")

        return {i: one(i) for i in ids}

    monkeypatch.setattr(client, "_read_agreed_streams", _read)
    monkeypatch.setattr(client, "list_wallets", lambda: list(e.wallets))

    def _create_wallet(chain, *, key_method="standard"):
        wid = e.claim_ids[len(e.claimed)]
        w = wallet(wid, chain, key_method)
        e.claimed.append(chain)
        e.streams.setdefault(wid, wallet_doc(wid))
        if not e.list_lag:
            e.wallets.append(w)
        return w

    monkeypatch.setattr(client, "create_wallet", _create_wallet)

    def _api(method, path, route_tag, body=None, **_kw):
        if e.api_refusals:
            message = e.api_refusals.pop(0)
            raise VarnirError(classify_rejection_message(message), message)
        e.api.append({"method": method, "path": path, "route": route_tag, "body": json.loads(body)})
        return e.api_response

    monkeypatch.setattr(client, "_api_signed", _api)
    monkeypatch.setattr(type(client), "_invoice_register_retry_delay", 0.0)
    monkeypatch.setattr(type(client), "_claimed_wallet_read_delays", (0, 0, 0, 0, 0))
    return e


def tx_of(e: Env, i: int = -1) -> Dict[str, Any]:
    return e.sent[i]["$tx"]


# -- the happy path -----------------------------------------------------------


def test_reuses_the_accounts_wallet_and_signs_the_ledger_create(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.api_response = {"id": "x", "url": "/pay/abc"}
    before = int(time.time() * 1000)

    inv = env.client.create_invoice(
        chain="niles", name="Order 1042", amount="25.5", reference="order-1042",
        description="Two coffees", callback_url="https://shop.example/hook",
    )

    assert env.claimed == [], "an existing wallet is reused, none is reserved"
    assert len(env.sent) == 1
    tx = tx_of(env)
    assert list(tx) == ["$namespace", "$contract", "$entry", "$i", "$o", "$expire"]
    assert tx["$contract"] == INVOICES + "@1" and tx["$entry"] == "create"
    owner = tx["$i"]["owner"]
    assert owner["$stream"] == ID
    inv_in = owner["invoice"]
    assert list(inv_in) == ["network", "token", "amount", "expires"]
    assert (inv_in["network"], inv_in["token"], inv_in["amount"]) == ("TRX-NILE", "#native", "25500000")
    assert before + 29 * 86_400_000 < inv_in["expires"] <= before + 30 * 86_400_000
    assert tx["$o"] == {"wallet": {"$stream": W1}}
    assert list(env.sent[0]["$sigs"]) == [ID], "$sigs is keyed by the stream id"

    # The signature verifies over the canonical bytes of the transaction as sent.
    from activeledger import canonical_json

    from varnir.signing import public_key_for_private_key, verify_payload

    assert verify_payload(canonical_json(tx), env.sent[0]["$sigs"][ID], public_key_for_private_key(KEY))

    # The display copy: only what the ledger does not hold.
    assert len(env.api) == 1 and env.api[0]["route"] == "POST /api/invoices"
    assert env.api[0]["body"] == {
        "owner": ID,
        "ledgerInvoiceId": invoice_id_of(env.umid(1)),
        "name": "Order 1042",
        "description": "Two coffees",
        "reference": "order-1042",
        "callbackUrl": "https://shop.example/hook",
    }
    assert inv.id == invoice_id_of(env.umid(1))
    assert inv.url == "https://scanner.varnir.site/pay/abc" and inv.path == "/pay/abc"
    assert (inv.address, inv.chain, inv.token) == ("addr-a1", "niles", "#native")
    assert (inv.amount, inv.raw_amount, inv.amount_adjusted) == ("25.5", "25500000", False)
    assert inv.wallet_id == W1 and inv.umid == env.umid(1) and inv.registered is True
    assert [w.id for w in inv.wallets] == [W1]


REGISTRY = network_config("testnet").token_registry_stream


def registry(env: Env, *entries) -> None:
    """The token registry stream as the nodes serve it: (ledger network, address, meta) entries."""
    tokens: Dict[str, Dict[str, Any]] = {}
    for network, address, meta in entries:
        tokens.setdefault(network, {})[address] = meta
    env.streams[REGISTRY] = {"tokens": tokens}


def usdt(**extra: Any) -> Any:
    return ("TRX-NILE", USDT, {"symbol": "USDT", "decimals": 6, "enabled": True, **extra})


def test_a_token_is_found_by_symbol_and_scaled_at_its_decimals(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    registry(env, usdt(), ("SEP", "1c7d", {"symbol": "USDT", "decimals": 6, "enabled": True}))
    inv = env.client.create_invoice(chain="niles", name="x", amount="2.5", currency="usdt")
    assert tx_of(env)["$i"]["owner"]["invoice"]["token"] == USDT
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "2500000"
    assert inv.token == USDT


def test_an_ambiguous_or_unknown_symbol_is_refused_before_anything_is_signed(env):
    registry(env)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency="USDT")
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_h3_a_symbol_matching_several_tokens_is_ambiguous_even_when_one_has_no_decimals(env):
    """Dropping the entry with no decimals would resolve the symbol to the other one silently."""
    registry(env, usdt(), ("TRX-NILE", "T" + "a" * 33, {"symbol": "USDT", "enabled": True}))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency="USDT")
    assert e.value.code == VarnirErrorCode.VALIDATION and "ambiguous" in e.value.message and not env.sent


@pytest.mark.parametrize("decimals", [None, 37, -1, True, "6"])
def test_h3_a_token_without_valid_decimals_is_refused(env, decimals):
    registry(env, usdt(decimals=decimals))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency=USDT)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


#: The testnet registry stream as the nodes served it on 2026-11-27, trimmed to three networks.
LIVE_REGISTRY = {
    "_id": REGISTRY,
    "tokens": {
        "POLYGON-AMOY": {AMOY_USDC: {
            "addedAt": "2026-09-29T06:18:27.161Z", "addedBy": "0e" * 32, "chargeable": True,
            "decimals": 6, "enabled": True, "symbol": "USDC"}},
        "TBNB": {TBNB_USDT: {
            "addedAt": "2026-09-26T22:58:59.611Z", "addedBy": "9f" * 32, "chargeable": True,
            "decimals": 18, "enabled": True, "symbol": "USDT"}},
        "TRX-NILE": {USDT: {
            "addedAt": "2026-09-05T10:48:46.998Z", "addedBy": "7d" * 32, "chargeable": True,
            "decimals": 6, "enabled": True, "symbol": "USDT"}},
    },
}


@pytest.mark.parametrize("currency", [
    "USDT", USDT, "0x" + USDT.upper(), "41" + USDT, "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsL",
])
def test_the_live_registry_shape_resolves_a_tron_token_by_symbol_hex_and_base58(env, currency):
    env.streams[REGISTRY] = LIVE_REGISTRY
    assert env.client._invoice_asset(chain_config("niles"), currency) == (USDT, 6, "USDT")
    assert env.client._invoice_asset(chain_config("tbnb"), "USDT") == (TBNB_USDT, 18, "USDT")


@pytest.mark.parametrize("currency", ["0x" + AMOY_USDC, AMOY_USDC])
def test_an_evm_address_starting_41_is_not_stripped(env, currency):
    env.streams[REGISTRY] = LIVE_REGISTRY
    assert env.client._invoice_asset(chain_config("polygon-amoy"), currency) == (AMOY_USDC, 6, "USDC")


@pytest.mark.parametrize("chain,currency,why", [
    ("niles", "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsM", "not a valid Tron address"),  # bad checksum
    ("niles", "ToTCnt8jV3hLHoJ8A3JREuqFo6bbvvn4sF", "not a valid Tron address"),  # version 0x42
    ("tbnb", "TH94ppRvVP2PobHDUrxB3xiLMMptKCbCd8", "a Tron address is not a token on tbnb"),  # 0x41 + TBNB USDT
])
def test_a_bad_or_misplaced_tron_address_is_refused_before_the_registry_is_read(env, chain, currency, why):
    env.streams[REGISTRY] = LIVE_REGISTRY
    env.unreadable.add(REGISTRY)
    with pytest.raises(VarnirError) as e:
        env.client._invoice_asset(chain_config(chain), currency)
    assert e.value.code == VarnirErrorCode.VALIDATION and why in e.value.message and not env.sent


@pytest.mark.parametrize("currency", ["USDT", USDT])
def test_h3_a_disabled_token_is_refused_by_symbol_and_address(env, currency):
    registry(env, usdt(enabled=False))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency=currency)
    assert e.value.code == VarnirErrorCode.VALIDATION and "disabled" in e.value.message and not env.sent


def test_h3_a_disabled_twin_does_not_make_a_symbol_ambiguous(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    registry(env, usdt(), ("TRX-NILE", "T" + "a" * 33, {"symbol": "USDT", "decimals": 18, "enabled": False}))
    assert env.client.create_invoice(chain="niles", name="x", amount="1", currency="USDT").token == USDT


def test_h3_an_unreadable_registry_is_a_retryable_node_unreachable_and_signs_nothing(env):
    env.unreadable.add(REGISTRY)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency=USDT)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and e.value.retryable and not env.sent


def test_h3_an_empty_registry_document_is_node_unreachable_and_signs_nothing(env):
    env.streams[REGISTRY] = {}
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency=USDT)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and e.value.retryable and not env.sent


def test_h3_a_registry_the_nodes_agree_is_absent_is_validation_and_signs_nothing(env):
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", currency=USDT)
    assert e.value.code == VarnirErrorCode.VALIDATION and not e.value.retryable and not env.sent


@pytest.mark.parametrize("decimals", [37, -1])
def test_h3_decimals_outside_0_to_36_are_no_scale_whatever_the_amount(env, decimals):
    # "1" would scale to a short raw at 37 decimals only if accepted: the 30-digit rule must not be what refuses it
    registry(env, usdt(decimals=decimals))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="0.000001", currency=USDT)
    assert e.value.code == VarnirErrorCode.VALIDATION and "decimals" in e.value.message and not env.sent


def test_h3_a_registry_entry_without_enabled_reads_as_enabled(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    registry(env, ("TRX-NILE", USDT, {"symbol": "USDT", "decimals": 6}))
    assert env.client.create_invoice(chain="niles", name="x", amount="1", currency="USDT").token == USDT


def test_h3_a_lying_gateway_cannot_change_the_decimals_or_the_token_address(env, monkeypatch):
    """The gateway serves USDT at 18 decimals and another address; the nodes serve the truth."""
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    registry(env, usdt())
    other = "ff" * 20

    def lying_gateway(*_a, **_k):
        return {"tokens": {"TRX-NILE": {
            USDT: {"symbol": "USDT", "decimals": 18, "enabled": True},
            other: {"symbol": "USDT", "decimals": 18, "enabled": True},
        }}}

    monkeypatch.setattr("varnir.client.gateway_get", lying_gateway)
    monkeypatch.setattr("varnir._commerce.gateway_get", lying_gateway)
    for currency in ("USDT", USDT):
        inv = env.client.create_invoice(chain="niles", name="x", amount="1", currency=currency)
        body = tx_of(env)["$i"]["owner"]["invoice"]
        assert body["token"] == USDT and body["amount"] == "1000000" and inv.raw_amount == "1000000"
        env.streams[W1].get("openInvoices", {}).clear()


def test_h3_the_registry_is_read_with_the_invoice_read_rules(env):
    registry(env, usdt())
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.client.create_invoice(chain="niles", name="x", amount="1", currency=USDT)
    assert REGISTRY in env.reads
    assert all(k.get("gateway_fallback") is False for k in env.read_kwargs)


def test_an_explicit_wallet_is_read_from_the_ledger_and_must_be_the_accounts(env):
    env.streams[W2] = {**wallet_doc(W2), "owner": "f" * 64}
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W2, name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NOT_OWNER and not env.sent

    env.streams[W2] = wallet_doc(W2)
    inv = env.client.create_invoice(wallet_id=W2, name="x", amount="1")
    assert inv.chain == "niles" and tx_of(env)["$o"]["wallet"]["$stream"] == W2


def test_with_no_wallet_one_is_claimed_once_and_then_reused(env):
    env.wallets = []
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert env.claimed == ["niles"]
    assert tx_of(env)["$o"]["wallet"]["$stream"] == W3


def test_new_wallet_always_claims(env):
    env.wallets = [wallet(W1)]
    env.client.create_invoice(chain="niles", name="x", amount="1", new_wallet=True)
    assert env.claimed == ["niles"]


# -- the same amount twice ----------------------------------------------------


def _open(env: Env, wid: str, *amounts: str, expires: int = None) -> None:
    exp = expires if expires is not None else int(time.time() * 1000) + 3_600_000
    env.streams[wid] = wallet_doc(
        wid, openInvoices={invoice_index_key("TRX-NILE", "#native", a): {"invoiceId": "i" + a, "expires": exp} for a in amounts}
    )


def test_a_taken_amount_moves_to_the_next_free_one_and_says_so(env):
    env.wallets = [wallet(W1)]
    _open(env, W1, "1000000", "1000001")
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "1000002"
    assert (inv.amount, inv.raw_amount, inv.amount_adjusted) == ("1.000002", "1000002", True)


def test_a_taken_amount_is_declined_by_default(env):
    env.wallets = [wallet(W1)]
    _open(env, W1, "1000000")
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.next_free_amount == "1000001" and not env.sent


def test_an_expired_entry_does_not_clash(env):
    env.wallets = [wallet(W1)]
    _open(env, W1, "1000000", expires=int(time.time() * 1000) - 1)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.raw_amount == "1000000" and inv.amount_adjusted is False


def test_refuse_mode_raises_with_the_free_amount_and_signs_nothing(env):
    env.wallets = [wallet(W1)]
    _open(env, W1, "1000000")
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="refuse")
    assert e.value.next_free_amount == "1000001" and not env.sent


def _node_says_taken(env: Env, wid: str, named: str, taken_amounts=("1000000",)) -> None:
    """The wallet read before signing was stale: by the time of the refusal the amounts are open, and ONE
    node's refusal names `named` as the next free amount (true or not)."""
    orig = env.client._submit
    once = {"done": False}

    def submit(tx, **kw):
        if not once["done"]:
            once["done"] = True
            for a in taken_amounts:
                _foreign_open(env, wid, a)
            env.refusals = [f"Invoices - INVOICE_AMOUNT_TAKEN {named}: an open invoice on this wallet already asks for 1000000"]
        return orig(tx, **kw)

    env.client._submit = submit


def test_a_clash_the_ledger_names_is_followed_by_local_recompute(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    _node_says_taken(env, W1, "1000001")
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert [t["$tx"]["$i"]["owner"]["invoice"]["amount"] for t in env.sent] == ["1000000", "1000001"]
    assert inv.amount_adjusted and inv.raw_amount == "1000001"


def test_a_node_naming_an_inflated_amount_is_not_followed(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    _node_says_taken(env, W1, "1001000")  # +1,000 units (and +1,000,000 below)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert inv.raw_amount == "1000001", "the locally computed amount, not the node's figure"
    env2 = [t["$tx"]["$i"]["owner"]["invoice"]["amount"] for t in env.sent]
    assert env2 == ["1000000", "1000001"]


def test_a_node_naming_a_wildly_inflated_amount_in_refuse_mode_gets_the_local_one_back(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    _node_says_taken(env, W1, "2000000")
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.next_free_amount == "1000001", "computed locally, not parsed from the node's message"
    assert "2000000" not in e.value.message and len(env.sent) == 1


def test_a_node_naming_a_lower_amount_is_not_followed(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    _node_says_taken(env, W1, "500", taken_amounts=("1000000", "1000001"))
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert inv.raw_amount == "1000002" and len(env.sent) == 2


def test_an_unreadable_wallet_or_a_run_beyond_the_bound_follows_nothing(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    _node_says_taken(env, W1, "1000001", taken_amounts=tuple(str(1000000 + n) for n in range(52)))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert e.value.code == VarnirErrorCode.CONTRACT_REJECTED and e.value.next_free_amount is None and len(env.sent) == 1


def test_the_refusal_kind_is_anchored_a_stray_mention_is_no_clash(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["something mentioning INVOICE_AMOUNT_TAKEN 7 in passing"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert e.value.next_free_amount is None and len(env.sent) == 1


# -- other refusals -----------------------------------------------------------


def test_a_full_wallet_moves_to_the_next_then_claims_one(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1)
    env.streams[W2] = wallet_doc(W2)
    full = "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices; use another wallet, or cancel one"
    env.refusals = [full, full]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W1, W2, W3]
    assert env.claimed == ["niles"] and inv.wallet_id == W3


def test_a_full_explicit_wallet_is_an_error_not_a_new_wallet(env):
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W1, name="x", amount="1")
    assert "INVOICE_WALLET_FULL" in e.value.message and env.claimed == []


def test_a_wallet_that_cannot_take_invoices_is_skipped_without_a_request(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, retired=True)
    env.streams[W2] = wallet_doc(W2, depositFeeRule={"tenantId": "t"})
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W3]


def test_a_tenancy_member_refused_by_the_ledger_is_never_sent_to_a_gateway(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - this identity belongs to a tenancy: its invoices belong to that tenancy and carry its fees, so create them through the tenancy's gateway."]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.CONTRACT_REJECTED and not env.api
    assert e.value.message.startswith("The ledger counts this identity as a tenancy member")
    assert "member-signed" not in e.value.message.split("The ledger said:")[0]
    assert "prepare-invoice" not in e.value.message and "submit-invoice" not in e.value.message


def test_a_refusal_for_want_of_a_live_tenancy_key_says_member_signed_invoices_are_not_allowed(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - a tenancy invoice needs a live tenancy key's signature on the shard ($i.tenant): create it through the tenancy's gateway, or, if the tenancy allows member-signed invoices, name the shard in $o.tenant"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.CONTRACT_REJECTED
    assert e.value.message.startswith("This identity belongs to a tenancy that does not allow member-signed invoices")


def test_a_non_owner_key_is_not_owner(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - only the identity's own owner key may create an invoice"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NOT_OWNER


def test_no_invoices_contract_configured_points_at_the_scanner_fallback(monkeypatch):
    cfg = network_config("testnet")
    stripped = type(cfg)(**{**cfg.__dict__, "contracts": {k: v for k, v in cfg.contracts.items() if k != "invoices"}})
    client = VarnirClient(identity=ID, private_key=KEY, config=stripped)
    with pytest.raises(VarnirError) as e:
        client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.VALIDATION and "create_scanner_invoice" in e.value.message


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "", "amount": "1", "chain": "niles"},
        {"name": "x", "amount": "1"},
        {"name": "x", "amount": "0", "chain": "niles"},
        {"name": "x", "amount": "1.0000001", "chain": "niles"},
        {"name": "x", "amount": "1", "chain": "niles", "expires_in": -5},
        {"name": "x", "amount": "1", "chain": "niles", "expires_in": 91 * 86400},
        {"name": "x", "amount": "1", "chain": "niles", "expires_in": 5, "expires_at": 1},
        {"name": "x", "amount": "1", "chain": "niles", "on_amount_taken": "pick"},
    ],
)
def test_bad_input_is_refused_before_any_request(env, kwargs):
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(**kwargs)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent and not env.api


def test_expires_in_sets_the_invoices_expiry(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    now = int(time.time() * 1000)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", expires_in=3600)
    assert abs(inv.expires_at - (now + 3_600_000)) < 5_000
    assert tx_of(env)["$i"]["owner"]["invoice"]["expires"] == inv.expires_at


# -- the display copy ---------------------------------------------------------


def test_a_refused_registration_still_returns_the_invoice_that_exists(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.api_refusals = ["This reference id is already in use by another invoice."]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", reference="dup")
    assert len(env.sent) == 1 and inv.registered is False
    assert "already in use" in inv.registration_error and inv.id == invoice_id_of(env.umid(1))
    # Fix the reference and register again: the ledger invoice is not created twice.
    shown = env.client.register_invoice(inv.id, name="x", reference="other")
    assert len(env.sent) == 1 and env.api[-1]["body"]["ledgerInvoiceId"] == inv.id and shown


def test_registration_waits_for_the_scanner_to_see_the_invoice(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.api_refusals = [
        "No such invoice on the ledger. If you have just created it, it may not have reached every node yet; try again.",
        "The ledger could not be read just now; try again.",
    ]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.registered and len(env.api) == 1 and len(env.sent) == 1


# -- cancel -------------------------------------------------------------------

INV = "d4" * 32


def _invoice_doc(**extra: Any) -> Dict[str, Any]:
    return {"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": W1, **extra}


def test_cancel_builds_and_signs_the_ledger_cancel(env):
    env.streams[INV] = _invoice_doc()
    result = env.client.cancel_invoice(INV)
    tx = tx_of(env)
    assert list(tx) == ["$namespace", "$contract", "$entry", "$i", "$o", "$expire"]
    assert tx["$entry"] == "cancel" and tx["$contract"] == INVOICES + "@1"
    assert tx["$i"] == {"owner": {"$stream": ID}}
    assert tx["$o"] == {"invoice": {"$stream": INV}, "wallet": {"$stream": W1}}
    assert list(env.sent[0]["$sigs"]) == [ID]
    assert (result.id, result.umid) == (INV, env.umid(1)) and not env.api


@pytest.mark.parametrize(
    "doc, code",
    [
        (None, VarnirErrorCode.NOT_FOUND),
        ({"kind": "varnir.wallet"}, VarnirErrorCode.NOT_FOUND),
        (_invoice_doc(creator="f" * 64), VarnirErrorCode.NOT_OWNER),
        (_invoice_doc(state="paid"), VarnirErrorCode.ALREADY_SETTLED),
        (_invoice_doc(state="cancelled"), VarnirErrorCode.ALREADY_SETTLED),
    ],
)
def test_cancel_refuses_before_signing(env, doc, code):
    if doc is not None:
        env.streams[INV] = doc
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice(INV)
    assert e.value.code == code and not env.sent


def test_cancel_wants_a_64_hex_id(env):
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice("INV123")
    assert e.value.code == VarnirErrorCode.VALIDATION


# -- retry safety (H1, H2) -----------------------------------------------------


def _retry_env(env: Env) -> int:
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    return int(time.time() * 1000) + 120_000


@pytest.mark.parametrize("mode", ["refuse", "next_free"])
def test_a_retry_after_a_lost_reply_returns_the_committed_invoice(env, mode):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError) as first:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken=mode)
    assert first.value.code == VarnirErrorCode.NODE_UNREACHABLE and len(env.sent) == 1
    # The fake wallet now records the commit, as the ledger does.
    assert len(env.streams[W1]["openInvoices"]) == 1

    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken=mode)
    assert len(env.sent) == 1, "no second create was signed"
    assert inv.id == invoice_id_of(env.umid(1)) and inv.raw_amount == "1000000" and inv.amount_adjusted is False
    assert env.api[-1]["body"]["ledgerInvoiceId"] == inv.id, "the display copy is registered on the retry"


def test_without_a_fixed_expiry_a_same_amount_call_is_a_clash_not_a_match(env):
    _retry_env(env)
    env.client.create_invoice(chain="niles", name="x", amount="1")
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.next_free_amount == "1000001" and len(env.sent) == 1


def test_a_different_invoice_at_the_amount_is_never_taken_for_the_retry(env):
    fixed = _retry_env(env)
    env.client.create_invoice(chain="niles", name="x", amount="1", expires_in=3600)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.next_free_amount == "1000001"


@pytest.mark.parametrize(
    "message",
    ["Invoices - INVOICE_AMOUNT_TAKEN 1000001: x", "Invoices - INVOICE_WALLET_FULL: x",
     "Invoices - the wallet cannot take an invoice: the wallet is retired"],
)
@pytest.mark.parametrize("mode", ["refuse", "next_free"])
def test_a_refusal_after_a_transport_failure_is_an_unknown_outcome_not_a_resign(env, message, mode):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1)
    env.streams[W2] = wallet_doc(W2)
    env.refusals = [message]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken=mode)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert len(env.sent) == 1, "nothing was signed again, no other wallet was tried"


def test_a_refusal_after_a_transport_failure_finds_our_own_commit(env):
    """The earlier node committed; the next node refused the duplicate as a clash."""
    fixed = _retry_env(env)
    env.lose_reply = 0
    # The commit happens, then the next node answers with the clash.
    def committed_then_clash(tx, **kw):
        env.refusals = []
        # What the first node did before its reply was lost:
        env.sent.append({"$tx": tx})
        iid = invoice_id_of("umid-9")
        inv = tx["$i"]["owner"]["invoice"]
        env.streams[W1]["openInvoices"] = {invoice_index_key(inv["network"], inv["token"], inv["amount"]): {"invoiceId": iid, "expires": inv["expires"]}}
        env.streams[iid] = {"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": W1, "umid": "umid-9", **inv}
        raise LedgerRejection("Invoices - INVOICE_AMOUNT_TAKEN 1000001: x", after_transport_failure=True)

    env.client._submit = committed_then_clash
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert inv.id == invoice_id_of("umid-9") and inv.amount_adjusted is False and len(env.sent) == 1


def test_a_node_saying_taken_while_the_agreed_read_says_free_is_not_followed(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert e.value.next_free_amount is None and len(env.sent) == 1


def test_a_committed_create_with_no_umid_is_an_unknown_outcome(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.no_umid = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.api


# -- wallets: lazy reads and the contract's own checks -------------------------


def test_wallet_state_is_read_one_wallet_at_a_time(env):
    env.wallets = [wallet(W1), wallet(W2), wallet(W3)]
    for w in (W1, W2, W3):
        env.streams[w] = wallet_doc(w)
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert W2 not in env.reads and W3 not in env.reads


def test_a_present_field_counts_even_when_null_as_the_contract_reads_it(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, retired=None)
    env.streams[W2] = wallet_doc(W2, depositFeeRule=None)  # null is allowed here, as in the contract
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert tx_of(env)["$o"]["wallet"]["$stream"] == W2


@pytest.mark.parametrize("extra", [{"role": "gas"}, {"type": "utxo"}, {"utxoBook": {}}, {"signed": 1}, {"mpcProtocol": "mpc2"}])
def test_other_unusable_wallets_are_skipped(env, extra):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, **extra)
    env.streams[W2] = wallet_doc(W2)
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert tx_of(env)["$o"]["wallet"]["$stream"] == W2


def test_a_ledger_lifecycle_refusal_on_the_reuse_path_tries_the_next_wallet(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1)
    env.streams[W2] = wallet_doc(W2)
    env.refusals = ["Invoices - the wallet cannot take an invoice: the Advanced wallet has no canary signature or signed DiffConsensus proof yet"]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.wallet_id == W2 and len(env.sent) == 2


# -- registration, legacy calls, transport -------------------------------------


@pytest.mark.parametrize(
    "lag",
    ["The invoice's wallet is not one of this identity's wallets here.",
     "The transaction that created that stream is not on the ledger."],
)
def test_registration_waits_for_a_new_wallet_and_the_creating_transaction(env, lag):
    env.wallets = []
    env.api_refusals = [lag, lag]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.registered and len(env.sent) == 1


def test_the_old_wallet_ids_call_gets_a_friendly_error(env):
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_ids=["W"], name="x", amount="1")
    assert e.value.code == VarnirErrorCode.VALIDATION and "create_scanner_invoice" in e.value.message


def test_a_200_with_a_non_json_body_is_a_varnir_error(monkeypatch):
    class _R:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b"<html>oops</html>"

    client = VarnirClient(identity=ID, private_key=KEY)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: _R())
    with pytest.raises(VarnirError):
        client.register_invoice("a" * 64, name="x")


def test_index_key_and_token_use_the_whole_string():
    from varnir.invoices import invoice_token

    assert invoice_token("0xAB\n") == "0xAB\n"


# -- re-review probes P1 to P5 -------------------------------------------------

FOREIGN = "f0" * 32


def _foreign_open(env: Env, wid: str, amount: str, expires: int = None) -> None:
    exp = expires if expires is not None else int(time.time() * 1000) + 3_600_000
    env.streams.setdefault(wid, wallet_doc(wid)).setdefault("openInvoices", {})[
        invoice_index_key("TRX-NILE", "#native", amount)
    ] = {"invoiceId": FOREIGN + amount, "expires": exp}
    env.streams[FOREIGN + amount] = {
        "kind": "varnir.invoice", "state": "open", "creator": "e" * 64, "wallet": wid,
        "network": "TRX-NILE", "token": "#native", "amount": amount, "expires": exp,
    }


@pytest.mark.parametrize("retry_mode", ["next_free"])
def test_p1_a_retry_finds_our_invoice_at_an_adjusted_amount(env, retry_mode):
    fixed = _retry_env(env)
    _foreign_open(env, W1, "1000000")
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "1000001"
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken=retry_mode)
    assert len(env.sent) == 1, "no second invoice at 1000002"
    assert inv.raw_amount == "1000001" and inv.amount_adjusted is True and inv.id == invoice_id_of(env.umid(1))


def test_p2_two_unrelated_calls_with_the_same_expiry_never_share_an_invoice(env):
    _retry_env(env)
    at = int(time.time() * 1000) + 3_600_000
    alice = env.client.create_invoice(chain="niles", name="alice", amount="1", expires_at=at)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="bob", amount="1", expires_at=at)
    assert e.value.next_free_amount == "1000001"
    assert [a["body"]["name"] for a in env.api] == ["alice"] and alice.id == env.api[0]["body"]["ledgerInvoiceId"]
    # Even in next_free mode bob gets his own invoice at the next amount.
    bob = env.client.create_invoice(chain="niles", name="bob", amount="1", expires_at=at, on_amount_taken="next_free")
    assert bob.id != alice.id and bob.raw_amount == "1000001"


@pytest.mark.parametrize("change", [{"creator": "e" * 64}, {"state": "paid"}, {"state": "cancelled"}, {"wallet": W2}, {"expires": 5}])
def test_a_matching_looking_invoice_with_other_terms_is_not_ours(env, change):
    fixed = _retry_env(env)
    env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    iid = invoice_id_of(env.umid(1))
    env.streams[iid] = {**env.streams[iid], **change}
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.next_free_amount == "1000001" and len(env.sent) == 1


def test_the_amount_limit_is_30_digits(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.client.create_invoice(chain="niles", name="x", amount="9" * 24)  # 30 digits raw
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1" + "0" * 24)  # 31 digits raw
    assert e.value.code == VarnirErrorCode.VALIDATION and len(env.sent) == 1


@pytest.mark.parametrize("message", ["Transaction Exists", "Stream position stale", "Invoices - something else entirely"])
def test_p4_any_refusal_after_a_transport_failure_is_unknown_without_our_commit(env, message):
    fixed = _retry_env(env)
    env.refusals = [message]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and len(env.sent) == 1


def test_p4_any_refusal_after_a_transport_failure_returns_our_commit_when_it_is_there(env):
    fixed = _retry_env(env)
    env.commit_then, env.commit_then_after = "Transaction Exists", True
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.id == invoice_id_of(env.umid(1)) and len(env.sent) == 1


def test_p4_without_the_retry_token_there_is_no_lookup_only_unknown(env):
    _retry_env(env)
    env.commit_then, env.commit_then_after = "Transaction Exists", True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and len(env.sent) == 1


@pytest.mark.parametrize("mode", ["refuse", "next_free"])
def test_p3_a_clean_clash_on_a_retry_is_checked_against_a_fresh_read(env, mode):
    """The wallet read before signing was stale; the ledger says taken because of our own commit."""
    fixed = _retry_env(env)
    env.commit_then = "Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken=mode)
    assert len(env.sent) == 1 and inv.id == invoice_id_of(env.umid(1)) and inv.amount_adjusted is False


def test_p3_a_clean_clash_on_a_retry_with_an_unreadable_wallet_is_unknown(env):
    fixed = _retry_env(env)

    def refuse_then_unreadable(*_a, **_k):
        env.unreadable.add(W1)
        raise VarnirError(VarnirErrorCode.CONTRACT_REJECTED, "Invoices - INVOICE_AMOUNT_TAKEN 1000001: x")

    env.client._submit = refuse_then_unreadable
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN


def test_a_retry_that_cannot_read_the_wallet_signs_nothing(env):
    fixed = _retry_env(env)
    env.unreadable.add(W1)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.sent


def test_h5_a_listed_wallet_the_nodes_agree_does_not_exist_is_an_unknown_outcome_on_a_retry(env):
    """Pinned: the retry scan cannot tell "never ours" from lag, so it signs nothing (another port
    skipped such a wallet and signed a second invoice)."""
    fixed = _retry_env(env)
    del env.streams[W1]  # listed by the gateway, the nodes agree there is no such stream
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W2] = wallet_doc(W2)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.sent


def test_h4_a_past_token_with_a_short_expires_in_is_a_lookup_miss_not_validation(env, monkeypatch):
    fixed = _retry_env(env)
    monkeypatch.setattr("time.time", lambda: (fixed + 5_000) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, expires_in=100)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.sent
    monkeypatch.setattr("time.time", lambda: (fixed + 25 * 60_000 + 60_000) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, expires_in=100)
    assert e.value.code == VarnirErrorCode.NOT_FOUND and not env.sent


def test_h4_without_a_token_a_past_expiry_is_still_a_validation(env):
    _retry_env(env)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", expires_at=int(time.time() * 1000) - 1000)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


@pytest.mark.parametrize("mode", ["refuse", "next_free"])
def test_h2_no_token_and_every_node_failing_on_submit_is_an_unknown_outcome_not_a_blind_retry(env, monkeypatch, mode):
    _retry_env(env)

    def all_nodes_fail(_nodes, body, **_kw):
        env.sent.append(json.loads(body))
        raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "none of the 4 nodes answered /")

    monkeypatch.setattr("varnir.client.send_to_any_node", all_nodes_fail)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken=mode)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not e.value.retryable
    assert "do not retry blindly" in e.value.message.lower() or "do not create it again" in e.value.message.lower()
    assert "list_invoices" in e.value.message and "fixed_expire_at" in e.value.message and len(env.sent) == 1


def test_h2_a_lost_reply_without_a_token_is_an_unknown_outcome_too(env):
    _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and len(env.sent) == 1


def test_h2_with_a_token_all_nodes_failing_stays_retryable(env):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and e.value.retryable


def test_p5_a_retry_is_refused_together_with_new_wallet(env):
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", new_wallet=True, fixed_expire_at=int(time.time() * 1000) + 60_000)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent and not env.claimed


def test_p5_a_retry_whose_first_wallet_is_now_full_still_finds_its_invoice(env):
    fixed = _retry_env(env)
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W2] = wallet_doc(W2)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    far = int(time.time() * 1000) + 3_600_000
    env.streams[W1]["openInvoices"].update({f"niles:#native:{n}": {"invoiceId": f"i{n}", "expires": far} for n in range(19)})
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]  # a create at W1 would now be refused clean
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert len(env.sent) == 1 and inv.id == invoice_id_of(env.umid(1))


def test_p5_a_retry_finds_the_invoice_on_a_later_wallet(env):
    fixed = _retry_env(env)
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W2] = wallet_doc(W2)
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W1, W2]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert len(env.sent) == 2 and inv.wallet_id == W2


def test_cancel_after_a_transport_failure_is_done_or_unknown(env):
    env.streams[INV] = _invoice_doc()
    env.refusals = ["Invoices - this invoice is cancelled, not open"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice(INV)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN

    # The first node did commit the cancel: the fresh read says so.
    env.refusals = ["Invoices - this invoice is cancelled, not open"]
    orig = env.client._submit

    def commit_then_refuse(tx, **kw):
        env.streams[INV] = _invoice_doc(state="cancelled", closedUmid="umid-c")
        return orig(tx, **kw)

    env.client._submit = commit_then_refuse
    done = env.client.cancel_invoice(INV)
    assert (done.id, done.umid) == (INV, "umid-c")


# -- final-check scenarios (one simple rule: scan all open entries) -------------


def test_r1_a_neighbour_freed_before_the_retry_does_not_hide_our_invoice(env):
    fixed = _retry_env(env)
    _foreign_open(env, W1, "1000000")
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    # The foreign invoice below ours is cancelled/paid/expired: 1000000 is free again.
    del env.streams[W1]["openInvoices"][invoice_index_key("TRX-NILE", "#native", "1000000")]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert len(env.sent) == 1, "no second invoice at 1000000"
    assert inv.id == invoice_id_of(env.umid(1)) and inv.raw_amount == "1000001" and inv.amount_adjusted is True


def test_r1_our_invoice_is_found_whatever_amount_it_was_signed_at(env):
    """The asked amount is free, our invoice sits far above it: the scan does not walk from the asked amount."""
    fixed = _retry_env(env)
    _foreign_open(env, W1, "1000000")
    _foreign_open(env, W1, "1000001")
    _foreign_open(env, W1, "1000002")
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "1000003"
    for gone in ("1000000", "1000001", "1000002"):
        del env.streams[W1]["openInvoices"][invoice_index_key("TRX-NILE", "#native", gone)]
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert len(env.sent) == 1 and inv.raw_amount == "1000003"


def test_r2_a_retry_never_claims_a_wallet_and_the_first_call_names_the_one_it_claimed(env):
    env.wallets = []
    env.list_lag = True
    env.lose_reply = 1
    with pytest.raises(VarnirError) as first:
        env.client.create_invoice(chain="niles", name="x", amount="1")  # no token: may claim
    assert env.claimed == ["niles"] and first.value.wallet_id == W3

    fixed = int(time.time() * 1000) + 120_000
    with pytest.raises(VarnirError) as retry:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert retry.value.code == VarnirErrorCode.VALIDATION, "not retryable: an automated retry would loop"
    assert "wallet_id" in retry.value.message
    assert env.claimed == ["niles"], "a retry claims nothing"
    assert len(env.sent) == 1


def test_r2_a_retry_with_the_wallet_id_reads_that_wallet_even_when_the_index_lags(env):
    env.wallets = []
    env.list_lag = True
    env.streams[W3] = wallet_doc(W3)
    fixed = int(time.time() * 1000) + 120_000
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(wallet_id=W3, name="x", amount="1", fixed_expire_at=fixed)
    inv = env.client.create_invoice(wallet_id=W3, name="x", amount="1", fixed_expire_at=fixed)
    assert len(env.sent) == 1 and inv.id == invoice_id_of(env.umid(1))


def test_r2_with_the_token_and_every_wallet_full_nothing_is_claimed(env):
    fixed = _retry_env(env)
    far = int(time.time() * 1000) + 3_600_000
    env.streams[W1]["openInvoices"] = {f"niles:#native:{n}": {"invoiceId": f"i{n}", "expires": far} for n in range(20)}
    for n in range(20):
        env.streams[f"i{n}"] = {"kind": "varnir.invoice", "state": "open", "creator": "e" * 64}
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert env.claimed == [] and e.value.code == VarnirErrorCode.VALIDATION


def test_r3_an_explicit_expiry_and_the_retry_token_are_refused_together(env):
    _retry_env(env)
    now = int(time.time() * 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", expires_at=now + 3_600_000, fixed_expire_at=now + 60_000)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_r3_a_retry_token_too_far_ahead_is_refused(env):
    _retry_env(env)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=int(time.time() * 1000) + 31 * 60_000)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_m3_a_miss_just_after_the_token_is_unknown_and_names_the_time_to_wait(env, monkeypatch):
    fixed = _retry_env(env)
    monkeypatch.setattr("time.time", lambda: (fixed + 5_000) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.sent
    assert str(fixed + 25 * 60_000 + 60_000) in e.value.message


@pytest.mark.parametrize("after_ms, code", [(25 * 60_000 + 59_999, VarnirErrorCode.OUTCOME_UNKNOWN), (25 * 60_000 + 60_000, VarnirErrorCode.NOT_FOUND)])
def test_m3_a_miss_is_definite_only_25_minutes_and_a_skew_margin_after_the_token(env, monkeypatch, after_ms, code):
    fixed = _retry_env(env)
    monkeypatch.setattr("time.time", lambda: (fixed + after_ms) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == code and not env.sent


@pytest.mark.parametrize("after_ms", [10 * 60_000, 40 * 60_000])
def test_h6_a_miss_never_claims_nothing_was_committed_for_an_invoice_that_is_no_longer_open(env, monkeypatch, after_ms):
    """Created (reply lost), then expired inside the window: the open-invoice index cannot show it."""
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, expires_in=100)
    assert len(env.sent) == 1  # it WAS committed
    monkeypatch.setattr("time.time", lambda: (fixed + after_ms) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, expires_in=100)
    expected = VarnirErrorCode.OUTCOME_UNKNOWN if after_ms < 26 * 60_000 else VarnirErrorCode.NOT_FOUND
    assert e.value.code == expected and len(env.sent) == 1
    low = e.value.message.lower()
    assert "list_invoices" in e.value.message
    assert "nothing was committed" not in low and "is safe" not in low


def test_m3_a_token_in_the_past_returns_the_invoice_a_late_commit_made(env, monkeypatch):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    # The timed-out node committed late; the token (the transaction's $expire) has passed.
    monkeypatch.setattr("time.time", lambda: (fixed + 5_000) / 1000)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.id == invoice_id_of(env.umid(1)) and len(env.sent) == 1


def test_h1_two_different_requests_sharing_a_token_are_not_taken_for_each_other(env):
    fixed = _retry_env(env)
    alice = env.client.create_invoice(chain="niles", name="alice", amount="1", reference="a", fixed_expire_at=fixed)
    for mode in ("refuse", "next_free"):
        with pytest.raises(VarnirError) as e:
            env.client.create_invoice(chain="niles", name="bob", amount="2", reference="b", fixed_expire_at=fixed, on_amount_taken=mode)
        assert e.value.code == VarnirErrorCode.VALIDATION and "unique per logical request" in e.value.message
    assert len(env.sent) == 1
    assert [a["body"]["name"] for a in env.api] == ["alice"], "alice's display copy is never overwritten"
    assert alice.id == env.api[0]["body"]["ledgerInvoiceId"]


def test_h1_a_lower_asked_amount_is_another_request_in_refuse_mode_too(env):
    fixed = _retry_env(env)
    env.client.create_invoice(chain="niles", name="alice", amount="2", fixed_expire_at=fixed)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="bob", amount="1", fixed_expire_at=fixed, on_amount_taken="refuse")
    assert e.value.code == VarnirErrorCode.VALIDATION and len(env.sent) == 1


def test_m1_a_timeout_without_a_token_does_not_advise_a_retry_that_cannot_match(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - something"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert "list_invoices" in e.value.message and "same fixed_expire_at" not in e.value.message


def test_m1_a_timeout_with_a_token_advises_the_same_token(env):
    fixed = _retry_env(env)
    env.refusals = ["Invoices - something"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert "same fixed_expire_at" in e.value.message


def test_r3_two_orders_with_equal_amounts_and_expiry_are_two_calls_without_a_shared_token(env):
    """alice and bob at the same absolute time: bob is a clash, never alice's invoice."""
    _retry_env(env)
    at = int(time.time() * 1000) + 3_600_000
    env.client.create_invoice(chain="niles", name="alice", amount="1", expires_at=at, reference="a")
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="bob", amount="1", expires_at=at, reference="b")
    assert [a["body"]["name"] for a in env.api] == ["alice"]


def test_r4_an_unreadable_invoice_stream_is_an_unknown_outcome_not_not_ours(env):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    env.unreadable.add(invoice_id_of(env.umid(1)))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and len(env.sent) == 1


def test_r5_in_refuse_mode_a_taken_amount_that_is_ours_is_returned_not_refused(env):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed, on_amount_taken="refuse")
    assert inv.id == invoice_id_of(env.umid(1)) and len(env.sent) == 1


def test_a_cancel_refused_after_a_transport_failure_on_a_paid_invoice_is_already_settled(env):
    env.streams[INV] = _invoice_doc()
    orig = env.client._submit

    def paid_meanwhile(tx, **kw):
        env.streams[INV] = _invoice_doc(state="paid")
        return orig(tx, **kw)

    env.client._submit = paid_meanwhile
    env.refusals = ["Invoices - this invoice is paid, not open"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice(INV)
    assert e.value.code == VarnirErrorCode.ALREADY_SETTLED


def test_a_retry_after_our_invoice_was_paid_is_already_settled_with_its_id(env):
    """The rebuilt identical create is refused as Transaction Exists: never a second invoice under one token."""
    fixed = _retry_env(env)
    env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    first = invoice_id_of(env.umid(1))
    env.streams[first]["state"] = "paid"
    del env.streams[W1]["openInvoices"][invoice_index_key("TRX-NILE", "#native", "1000000")]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.ALREADY_SETTLED
    assert e.value.invoice_id == first
    assert "new fixed_expire_at" in e.value.message
    assert len(env.sent) == 2, "the rebuilt create was sent and refused as Transaction Exists"
    assert len(env.committed) == 1, "never a second invoice"


# -- security review: the token-reuse check must not hide our invoice or claim "nothing signed" --


def _other_request_entry(env: Env, wid: str, amount: str, expires: int) -> str:
    """An open invoice of THIS identity with the same expiry but another request's amount."""
    iid = "ab" * 31 + "01"
    env.streams[wid].setdefault("openInvoices", {})[invoice_index_key("TRX-NILE", "#native", amount)] = {"invoiceId": iid, "expires": expires}
    env.streams[iid] = {
        "kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": wid, "network": "TRX-NILE",
        "token": "#native", "amount": amount, "expires": expires,
    }
    return iid


def test_a_mismatching_entry_earlier_in_the_scan_does_not_hide_our_own_invoice(env):
    fixed = _retry_env(env)
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed, on_amount_taken="next_free")
    ours = env.streams[invoice_id_of(env.umid(1))]
    # Another request that reused the token, at a LOWER amount: sorts BEFORE ours in the scan.
    _other_request_entry(env, W1, "1000000", ours["expires"])
    assert "niles:#native:1000000" < "niles:#native:2000000"
    inv = env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed, on_amount_taken="next_free")
    assert inv.id == invoice_id_of(env.umid(1)) and len(env.sent) == 1


def test_a_mismatch_on_the_first_wallet_does_not_hide_our_invoice_on_the_next(env):
    fixed = _retry_env(env)
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W2] = wallet_doc(W2)
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed)
    ours = env.streams[invoice_id_of(env.umid(1))]
    _other_request_entry(env, W1, "1000000", ours["expires"])
    inv = env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed)
    assert inv.wallet_id == W2 and len(env.sent) == 2


def test_token_reuse_is_reported_only_when_nothing_acceptable_was_found_before_signing(env):
    fixed = _retry_env(env)
    exp = fixed - 180_000 + 30 * 86_400_000 - 3_600_000
    _other_request_entry(env, W1, "1000000", exp)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed, on_amount_taken="refuse")
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent and "Nothing was signed" in e.value.message


def test_after_a_submit_a_mismatching_entry_is_not_ours_and_the_outcome_is_unknown_never_nothing_signed(env):
    fixed = _retry_env(env)
    exp = fixed - 180_000 + 30 * 86_400_000 - 3_600_000
    env.refusals = ["Invoices - something else entirely"]
    env.refusals_after_transport_failure = True
    # The conflicting entry appears only after the first (pre-sign) read.
    orig = env.client._submit

    def submit(tx, **kw):
        _other_request_entry(env, W1, "3000000", exp)
        return orig(tx, **kw)

    env.client._submit = submit
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert "already used by another" not in e.value.message and len(env.sent) == 1


def test_an_unreadable_invoice_after_a_submit_does_not_say_nothing_was_signed(env):
    fixed = _retry_env(env)
    exp = fixed - 180_000 + 30 * 86_400_000 - 3_600_000
    env.refusals = ["Invoices - something else entirely"]
    env.refusals_after_transport_failure = True
    orig = env.client._submit

    def submit(tx, **kw):
        iid = _other_request_entry(env, W1, "3000000", exp)
        env.unreadable.add(iid)
        return orig(tx, **kw)

    env.client._submit = submit
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert "Nothing was signed." not in e.value.message and "Do not create it again" in e.value.message


@pytest.mark.parametrize("delta, accepted", [(-1, False), (0, True), (1, True), (5, True)])
def test_the_next_free_hit_boundary_is_asked_and_above(env, delta, accepted):
    """In next_free mode a hit at asked-1 is another request; asked and anything above may be ours."""
    fixed = _retry_env(env)
    exp = fixed - 180_000 + 30 * 86_400_000 - 3_600_000
    asked = 2_000_000
    iid = _other_request_entry(env, W1, str(asked + delta), exp)
    if accepted:
        inv = env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed, on_amount_taken="next_free")
        assert inv.id == iid and not env.sent
    else:
        with pytest.raises(VarnirError) as e:
            env.client.create_invoice(chain="niles", name="x", amount="2", fixed_expire_at=fixed, on_amount_taken="next_free")
        assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


# -- the pay-to address comes from the agreed ledger state, never from the gateway ---------


def test_a_listed_wallet_whose_address_differs_from_the_ledgers_is_skipped(env):
    env.wallets = [VarnirWallet(id=W1, address="GATEWAY-LIE", chain="niles", symbol="TRX", key_method="standard"), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, address="LEDGER-ADDR")
    env.streams[W2] = wallet_doc(W2)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.wallet_id == W2 and inv.address == "addr-b2" and inv.wallets[0].address == "addr-b2"
    assert [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W2]


def test_the_returned_address_is_the_ledgers(env):
    env.wallets = [VarnirWallet(id=W1, address="LEDGER-ADDR", chain="niles", symbol="TRX", key_method="standard")]
    env.streams[W1] = wallet_doc(W1, address="LEDGER-ADDR")
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.address == "LEDGER-ADDR" and inv.wallets[0].address == "LEDGER-ADDR"


def test_a_listed_wallet_the_nodes_agree_does_not_exist_is_unusable_not_an_outage(env):
    env.wallets = [wallet(W1)]  # listed, but no such stream on the ledger
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.wallet_id == W3 and env.claimed == ["niles"]


def test_a_claim_answer_naming_another_address_than_the_ledger_is_refused(env):
    env.wallets = []

    def claim(chain, *, key_method="standard"):
        env.claimed.append(chain)
        env.streams[W3] = wallet_doc(W3, address="LEDGER-NEW")
        return VarnirWallet(id=W3, address="GATEWAY-LIE", chain=chain, symbol="TRX", key_method=key_method)

    env.client.create_wallet = claim
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert not env.sent and e.value.wallet_id == W3


def test_the_claimed_wallets_address_is_the_ledgers_when_they_agree(env):
    env.wallets = []

    def claim(chain, *, key_method="standard"):
        env.claimed.append(chain)
        env.streams[W3] = wallet_doc(W3, address="LEDGER-NEW")
        return VarnirWallet(id=W3, address="LEDGER-NEW", chain=chain, symbol="TRX", key_method=key_method)

    env.client.create_wallet = claim
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.address == "LEDGER-NEW"


def test_m1_a_claimed_wallet_a_node_has_not_applied_yet_is_read_again(env):
    env.wallets = []
    env.lag_owner[W3] = 3  # three reads show no owner (within the five-read backoff)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", new_wallet=True)
    assert inv.wallet_id == W3 and env.claimed == ["niles"] and len(env.sent) == 1


def test_m1_a_claimed_wallet_that_stays_invisible_is_not_retryable_and_names_the_wallet(env):
    env.wallets = []
    env.lag_owner[W3] = 99
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", new_wallet=True)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and e.value.wallet_id == W3
    assert e.value.retryable is False
    assert not env.sent and env.claimed == ["niles"]
    env.lag_owner.clear()
    inv = env.client.create_invoice(wallet_id=W3, name="x", amount="1")
    assert inv.wallet_id == W3 and env.claimed == ["niles"]


def test_m2_the_address_and_amount_reads_never_use_the_gateway_fallback_and_the_testnet_contract_keeps_the_setting(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert env.read_kwargs and all(k.get("gateway_fallback") is False for k in env.read_kwargs)
    assert all(k.get("quorum") == 1 for k in env.read_kwargs), "the testnet contract keeps the client's setting"


def _client_with(config) -> VarnirClient:
    return VarnirClient(identity=ID, private_key=KEY, config=config)


def _quorum_of(client: VarnirClient) -> int:
    seen: List[Any] = []

    def fake(ids, *, quorum=None, gateway_fallback=None):
        seen.append(quorum)
        return {i: (None, "no quorum") for i in ids}

    client._read_agreed_streams = fake  # type: ignore[method-assign]
    client._invoice_read(["a" * 64])
    return seen[0]


OTHER_CONTRACT = "ab" * 32
NODES = ["http://k8s-node-0.svc:5260", "http://k8s-node-1.svc:5260"]


@pytest.mark.parametrize("config, expected", [
    # the testnet contract id is the signal, even on a re-pointed, differently hosted config
    (network_config("testnet", ledger_nodes=["http://localhost:5260"]), 1),
    (network_config("testnet", ledger_nodes=NODES), 1),
    # a different invoices contract on a config still NAMED testnet is not the testnet
    (network_config("testnet", ledger_nodes=NODES, contracts={"invoices": OTHER_CONTRACT}), 2),
    (network_config("testnet", ledger_nodes=["http://localhost:5260"], contracts={"invoices": OTHER_CONTRACT}), 2),
])
def test_s1_the_single_node_quorum_follows_the_contract_id_never_the_name_or_the_hosts(config, expected):
    assert _quorum_of(_client_with(config)) == expected


def test_s1_a_custom_named_config_with_the_testnet_contract_uses_one_node():
    cfg = type(network_config("testnet"))(**{**network_config("testnet").__dict__, "name": "my-private-net"})
    assert _quorum_of(_client_with(cfg)) == 1


def test_s1_the_explicit_opt_in_allows_one_node_and_a_higher_setting_still_applies():
    cfg = network_config("testnet", ledger_nodes=["http://localhost:5260"], contracts={"invoices": OTHER_CONTRACT})
    assert _quorum_of(VarnirClient(identity=ID, private_key=KEY, config=cfg, allow_single_node_invoice_reads=True)) == 1
    assert _quorum_of(VarnirClient(identity=ID, private_key=KEY, config=cfg, allow_single_node_invoice_reads=True,
                                   node_read_quorum=3)) == 3
    assert _quorum_of(VarnirClient(identity=ID, private_key=KEY, config=cfg, node_read_quorum=3)) == 3


@pytest.mark.parametrize("call", ["create", "cancel"])
def test_s1_too_few_nodes_is_a_validation_up_front_naming_the_number_needed(call):
    cfg = network_config("testnet", ledger_nodes=["http://localhost:5260"], contracts={"invoices": OTHER_CONTRACT})
    client = _client_with(cfg)
    client._read_agreed_streams = lambda *a, **k: pytest.fail("no read may be made")  # type: ignore[method-assign]
    with pytest.raises(VarnirError) as e:
        if call == "create":
            client.create_invoice(chain="niles", name="x", amount="1")
        else:
            client.cancel_invoice("a" * 64)
    assert e.value.code == VarnirErrorCode.VALIDATION and not e.value.retryable
    assert "at least 2 ledger nodes" in e.value.message and "Got 1" in e.value.message


def test_s1_two_configured_nodes_outside_the_testnet_contract_are_enough(env):
    env.client.config = network_config("testnet", ledger_nodes=NODES, contracts={"invoices": OTHER_CONTRACT})
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.client.create_invoice(chain="niles", name="x", amount="1")
    assert env.read_kwargs and all(k.get("quorum") == 2 and k.get("gateway_fallback") is False for k in env.read_kwargs)


def test_the_real_read_helper_honours_the_overrides(monkeypatch):
    from varnir import client as client_module

    seen = {}

    class R:
        ok = False
        doc = None
        reason = "no quorum"

    def fake(nodes, ids, *, quorum):
        seen["quorum"] = quorum
        return {i: R() for i in ids}

    monkeypatch.setattr(client_module, "read_streams_from_nodes", fake)
    c = VarnirClient(identity=ID, private_key=KEY, node_read_gateway_fallback=True)
    called = []
    monkeypatch.setattr(c, "_read_stream_doc", lambda i: called.append(i) or {"x": 1})
    assert c._read_agreed_streams(["a" * 64], quorum=2, gateway_fallback=False)["a" * 64][0] is None
    assert seen["quorum"] == 2 and not called, "no gateway read when the fallback is overridden off"
    assert c._read_agreed_streams(["a" * 64])["a" * 64][0] == {"x": 1} and called


def test_the_wallet_id_path_refuses_an_empty_address(env):
    env.streams[W2] = wallet_doc(W2, address="")
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W2, name="x", amount="1")
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


@pytest.mark.parametrize("taken, ok", [(50, True), (51, False)])
def test_the_next_free_bound_is_fifty_above_the_asked_amount(env, taken, ok):
    far = int(time.time() * 1000) + 3_600_000
    env.streams[W1] = wallet_doc(W1, openInvoices={
        invoice_index_key("TRX-NILE", "#native", str(1000000 + n)): {"invoiceId": f"i{n}", "expires": far} for n in range(taken)
    })
    if ok:
        assert env.client._local_next_free(W1, chain_cfg(), "#native", "1000000", "1000000", Exception()) == "1000050"
    else:
        with pytest.raises(VarnirError) as e:
            env.client._local_next_free(W1, chain_cfg(), "#native", "1000000", "1000000", Exception())
        assert e.value.next_free_amount is None


def chain_cfg():
    from varnir.networks import chain_config

    return chain_config("niles")
def test_a_retry_found_invoice_carries_the_ledgers_address(env):
    fixed = _retry_env(env)
    env.wallets = [VarnirWallet(id=W1, address="LEDGER-ADDR", chain="niles", symbol="TRX", key_method="standard")]
    env.streams[W1] = wallet_doc(W1, address="LEDGER-ADDR")
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.address == "LEDGER-ADDR" and len(env.sent) == 1


@pytest.mark.parametrize(
    "doc_change",
    [{"owner": "f" * 64}, {"network": "sep"}, {"address": None}, {"address": ""}],
)
def test_a_listed_wallet_the_ledger_does_not_bind_is_never_signed_for(env, doc_change):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = {**wallet_doc(W1), **doc_change}
    env.streams[W2] = wallet_doc(W2)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.wallet_id == W2 and [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W2]


def test_an_unreadable_listed_wallet_is_never_signed_for_nor_replaced_by_a_claim(env):
    env.wallets = [wallet(W1)]
    env.unreadable.add(W1)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and not env.sent and env.claimed == []


def test_a_claimed_wallet_the_ledger_does_not_show_as_ours_is_refused_and_named(env):
    env.wallets = []

    def claim(chain, *, key_method="standard"):
        env.claimed.append(chain)
        env.streams[W3] = {**wallet_doc(W3), "owner": "f" * 64}
        return wallet(W3, chain)

    env.client.create_wallet = claim
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert not env.sent and e.value.wallet_id == W3


# -- next_free_amount is only ever set where the SDK computed it ----------------


def test_errors_built_from_node_text_never_carry_a_next_free_amount():
    text = "Invoices - INVOICE_AMOUNT_TAKEN 1000001: an open invoice"
    for code in (VarnirErrorCode.CONTRACT_REJECTED, VarnirErrorCode.OUTCOME_UNKNOWN, VarnirErrorCode.NOT_OWNER, VarnirErrorCode.TENANT_NEEDS_GATEWAY):
        assert VarnirError(code, text).next_free_amount is None
    assert LedgerRejection(text).next_free_amount is None


def test_the_unknown_outcome_and_tenancy_wrappers_carry_none(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", on_amount_taken="next_free")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and "1000001" in e.value.message
    assert e.value.next_free_amount is None

    env.refusals = ["Invoices - this identity belongs to a tenancy ... INVOICE_AMOUNT_TAKEN 7"]
    env.refusals_after_transport_failure = False
    with pytest.raises(VarnirError) as e2:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e2.value.code == VarnirErrorCode.CONTRACT_REJECTED and e2.value.next_free_amount is None


def test_a_next_free_amount_past_30_digits_is_refused_locally_before_signing(env):
    env.wallets = [wallet(W1)]
    top = "9" * 30
    env.streams[W1] = wallet_doc(W1, openInvoices={invoice_index_key("TRX-NILE", "#native", top): {"invoiceId": "i", "expires": int(time.time() * 1000) + 3_600_000}})
    for mode in ("refuse", "next_free"):
        with pytest.raises(VarnirError) as e:
            env.client.create_invoice(chain="niles", name="x", amount="9" * 24 + ".999999", on_amount_taken=mode)
        assert e.value.code == VarnirErrorCode.VALIDATION and e.value.next_free_amount is None and not env.sent


def test_a_past_token_with_wallet_id_and_an_unreadable_wallet_is_unknown_never_not_found(env, monkeypatch):
    fixed = int(time.time() * 1000) + 120_000
    env.streams[W1] = wallet_doc(W1)
    env.unreadable.add(W1)
    monkeypatch.setattr("time.time", lambda: (fixed + 30 * 60_000) / 1000)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W1, name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and not env.sent


def test_without_a_token_an_unreadable_named_wallet_is_a_retryable_read_error(env):
    env.streams[W1] = wallet_doc(W1)
    env.unreadable.add(W1)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W1, name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and e.value.retryable and not env.sent


def test_an_agreed_absence_of_the_named_wallet_is_not_found(env):
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(wallet_id=W2, name="x", amount="1")
    assert e.value.code in (VarnirErrorCode.NOT_FOUND, VarnirErrorCode.NODE_UNREACHABLE)


def test_an_unreadable_listed_wallet_never_triggers_a_claim(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, retired=True)  # read and unusable
    env.streams[W2] = wallet_doc(W2)
    env.unreadable.add(W2)  # a transient outage
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and env.claimed == [] and not env.sent


def test_a_claim_happens_only_when_every_listed_wallet_was_read_and_found_unusable(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, retired=True)
    env.streams[W2] = wallet_doc(W2, mpcFrozen=True)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert env.claimed == ["niles"] and inv.wallet_id == W3


def test_cancel_with_a_failed_read_is_a_retryable_error_never_not_found(env):
    env.streams[INV] = _invoice_doc()
    env.unreadable.add(INV)
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice(INV)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and e.value.retryable and not env.sent


def test_cancel_of_an_invoice_the_nodes_agree_is_absent_is_not_found(env):
    with pytest.raises(VarnirError) as e:
        env.client.cancel_invoice(INV)
    assert e.value.code == VarnirErrorCode.NOT_FOUND and not env.sent


# -- a clean "Transaction Exists": the rebuilt identical create names the first call's invoice --


def _te_env(env: Env) -> int:
    """A first call with the token committed, and the wallet's index no longer showing it (a stale
    read), so only the entry's umid finds it."""
    fixed = _retry_env(env)
    env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    env.streams[W1]["openInvoices"] = {}
    env.api = []
    return fixed


def test_a_clean_transaction_exists_with_the_token_returns_the_open_invoice_it_names_and_registers_it(env):
    fixed = _te_env(env)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.id == invoice_id_of(env.umid(1)) and inv.umid == env.umid(1)
    assert len(env.sent) == 2 and len(env.committed) == 1
    assert env.api[-1]["body"]["ledgerInvoiceId"] == inv.id


def test_a_clean_transaction_exists_without_the_token_is_an_unknown_outcome_never_contract_rejected(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.refusals = ["Transaction Exists : abc"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN
    assert "list_invoices" in e.value.message


def test_a_clean_transaction_exists_whose_invoice_is_not_readable_as_ours_is_an_unknown_outcome(env):
    fixed = _retry_env(env)
    env.refusals = ["Transaction Exists : abc"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN


@pytest.mark.parametrize("change", [
    {"creator": "e" * 64},
    {"wallet": W2},
    {"kind": "varnir.other"},
    {"amount": "1e6"},
    {"state": "pending"},
])
def test_a_transaction_exists_invoice_that_is_not_ours_or_not_usable_is_an_unknown_outcome(env, change):
    fixed = _te_env(env)
    iid = invoice_id_of(env.umid(1))
    env.streams[iid] = {**env.streams[iid], **change}
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN and e.value.invoice_id is None
    assert not env.api, "nothing registered"


@pytest.mark.parametrize("state", ["paid", "cancelled", "expired"])
def test_a_transaction_exists_whose_invoice_was_settled_is_already_settled_with_the_id(env, state):
    fixed = _te_env(env)
    iid = invoice_id_of(env.umid(1))
    env.streams[iid]["state"] = state
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.ALREADY_SETTLED and e.value.invoice_id == iid
    assert f"invoice {iid}, which is {state} now" in e.value.message


def test_a_transaction_exists_after_a_transport_failure_also_finds_the_invoice_by_its_umid(env):
    fixed = _te_env(env)
    env.refusals = [f"Transaction Exists : {env.umid(1)}"]
    env.refusals_after_transport_failure = True
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.id == invoice_id_of(env.umid(1))


def test_the_entry_umids_are_hashed_from_the_bytes_sent(env, monkeypatch):
    """Below build 51103 the umid is the whole entry's hash: found by the second candidate."""
    fixed = _retry_env(env)
    env.refusals = ["Transaction Exists : x"]
    sent_bodies: List[str] = []
    orig = env.client._submit

    def submit(tx, **kw):
        signed = kw.get("on_signed")

        def capture(message, body):
            sent_bodies.append(body)
            signed(message, body)

        return orig(tx, **{**kw, "on_signed": capture})

    env.client._submit = submit

    def plant(tx):
        # The ledger holds the invoice under sha256(the whole entry as sent).
        umid = hashlib.sha256(sent_bodies[-1].encode("utf-8")).hexdigest()
        inv = tx["$i"]["owner"]["invoice"]
        env.streams[invoice_id_of(umid)] = {
            "kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": W1, "umid": umid, **inv,
        }

    env.before_submit = plant
    inv = env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert inv.umid == hashlib.sha256(sent_bodies[-1].encode("utf-8")).hexdigest()


# -- "Nothing was signed" only where true --


def test_after_signed_creates_were_refused_the_error_never_says_nothing_was_signed(env):
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1)
    env.streams[W2] = wallet_doc(W2)
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]
    env.before_submit = lambda _tx: env.unreadable.add(W2)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE
    assert "Every create this call signed was refused, so nothing was committed." in e.value.message
    assert "Nothing was signed" not in e.value.message


def test_a_token_call_whose_signed_create_was_refused_says_so_in_no_usable_wallet(env):
    fixed = _retry_env(env)
    env.refusals = ["Invoices - INVOICE_WALLET_FULL: x"]
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1", fixed_expire_at=fixed)
    assert e.value.code == VarnirErrorCode.VALIDATION and "no usable wallet" in e.value.message
    assert "Every create this call signed was refused" in e.value.message
    assert "Nothing was signed" not in e.value.message


def test_before_anything_is_signed_the_error_still_says_nothing_was_signed(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1, retired=True)
    env.unreadable.add(W1)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert "Nothing was signed." in e.value.message and not env.sent


# -- the deposit minimum --


def test_an_amount_below_the_native_deposit_minimum_is_refused_before_any_wallet_is_read(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    # Tron Nile's testnet native minimum is 0.1 TRX.
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="0.099999")
    assert e.value.code == VarnirErrorCode.VALIDATION
    assert e.value.message == (
        "The minimum payment on Tron Nile is 0.1 TRX. Smaller deposits are not registered, so this "
        "invoice could never be paid. Nothing was signed."
    )
    assert not env.sent and env.claimed == [] and W1 not in env.reads


def test_an_amount_exactly_at_the_deposit_minimum_is_invoiced(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    env.client.create_invoice(chain="niles", name="x", amount="0.1")
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "100000"


def test_a_stablecoin_below_one_whole_unit_is_refused_and_an_unpriced_token_is_not_gated(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    other = "77" * 20
    registry(env, usdt(), ("TRX-NILE", other, {"symbol": "ZZZ", "decimals": 6, "enabled": True}))
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="0.5", currency="USDT")
    assert e.value.code == VarnirErrorCode.VALIDATION
    assert e.value.message.startswith("The minimum payment on Tron Nile is 1 USDT.")
    assert not env.sent
    env.client.create_invoice(chain="niles", name="x", amount="0.000001", currency="ZZZ")
    assert tx_of(env)["$i"]["owner"]["invoice"]["amount"] == "1"


# -- a tenancy member: member-signed invoices --

from varnir.invoices import invoice_terms_for  # noqa: E402
from varnir.tenant_tag import shard_index_for, shard_stream_id, tenant_member_hash  # noqa: E402

TENANT = "7e" * 32
ASSET = f"TRX-NILE:{USDT}"
DAY = 86_400_000
RULE = {
    "service": {"bps": 100, "assets": {ASSET: {"min": "250000", "flat": "0"}}},
    "deposit": {"bps": 50, "assets": {ASSET: {"min": "100000", "flat": "0"}}},
}
CEILING = {
    "service": {"bps": 120, "assets": {ASSET: {"min": "500000", "flat": "100000"}}},
    "deposit": {"bps": 100, "assets": {ASSET: {"min": "500000", "flat": "0"}}},
    "version": 1,
}
_UNSET = object()


def tenant_master(rule: Any = _UNSET, **extra: Any) -> Dict[str, Any]:
    master = {
        "kind": "varnir.tenant",
        "tenantId": TENANT,
        "signing": {"mode": "membership", "leaseMs": 30 * DAY},
        "suspended": False,
        "feeConfig": {
            "version": 3, "shards": 4, "rates": {},
            "invoiceFee": {**RULE, **({"memberSigned": True} if rule is _UNSET else rule)},
        },
        "invoiceFeeCeiling": CEILING,
        "creditPrices": {"invoice.service": 5, "invoice.deposit": 5},
    }
    for k, v in extra.items():
        if v is None:
            master.pop(k, None)
        else:
            master[k] = v
    return master


def member(env: Env, master: Any = None, **tm: Any) -> None:
    master = tenant_master() if master is None else master
    env.streams[TENANT] = master
    record = {
        "h": tenant_member_hash(master, ID), "issued": 10,
        "expires": int(time.time() * 1000) + 10 * DAY, "m": TENANT,
    }
    for k, v in tm.items():
        if v is None:
            record.pop(k, None)
        else:
            record[k] = v
    env.streams[ID] = {"tm": record}
    registry(env, usdt())
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)


def _member_create(env: Env, **kw: Any):
    return env.client.create_invoice(chain="niles", name="x", amount="100", currency="USDT", **kw)


def test_a_member_of_a_tenancy_that_allows_member_signed_invoices_signs_a_tenancy_invoice_itself(env):
    member(env)
    inv = _member_create(env)
    tx = tx_of(env)
    assert list(tx) == ["$namespace", "$contract", "$entry", "$i", "$o", "$expire", "$r"]
    fees = invoice_terms_for(tenant_master(), 3, "TRX-NILE", USDT)
    shard = shard_stream_id(TENANT, shard_index_for(ID, tenant_master()["feeConfig"]))
    assert tx["$i"] == {"owner": {
        "$stream": ID, "invoice": tx["$i"]["owner"]["invoice"],
        "tenant": {"id": TENANT, "version": 3, "maxFee": "0", "invoiceFee": fees},
    }}, "no $i.tenant: nothing for the tenancy to sign"
    assert tx["$o"] == {"wallet": {"$stream": W1}, "tenant": {"$stream": shard}}
    assert tx["$r"] == {"tenant": TENANT}
    assert tx["$expire"] <= int(time.time() * 1000) + 60 * 60_000, "$expire within the hour"
    assert list(env.sent[0]["$sigs"]) == [ID], "the member alone signs"
    from activeledger import canonical_json

    from varnir.signing import public_key_for_private_key, verify_payload

    assert verify_payload(canonical_json(tx), env.sent[0]["$sigs"][ID], public_key_for_private_key(KEY))
    assert env.labels == [TENANT], "sent with the tenancy's entry label"
    assert inv.tenant is not None
    assert (inv.tenant.id, inv.tenant.shard_id, inv.tenant.fees) == (TENANT, shard, fees)
    assert inv.raw_amount == "100000000"


def test_a_hub_invoice_carries_no_tenant_and_any_node_takes_it(env):
    env.wallets = [wallet(W1)]
    env.streams[W1] = wallet_doc(W1)
    inv = env.client.create_invoice(chain="niles", name="x", amount="1")
    assert inv.tenant is None and env.labels == [] and "$r" not in tx_of(env)


def test_a_member_signed_retry_with_the_token_is_looked_up_like_a_hub_one(env):
    member(env)
    fixed = int(time.time() * 1000) + 120_000
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        _member_create(env, fixed_expire_at=fixed)
    inv = _member_create(env, fixed_expire_at=fixed)
    assert len(env.sent) == 1 and inv.id == invoice_id_of(env.umid(1))
    assert env.sent[0]["$tx"]["$expire"] == fixed


@pytest.mark.parametrize("master", [
    tenant_master(rule={}),
    tenant_master(signing={"mode": "live"}),
    tenant_master(signing=None),
], ids=["the rule has no memberSigned", "live signing", "no signing (live)"])
def test_a_member_whose_tenancy_does_not_allow_member_signed_invoices_is_validation_before_signing(env, master):
    member(env, master)
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent
    assert "does not allow member-signed invoices" in e.value.message and "gateway" not in e.value.message


def test_a_member_whose_membership_was_revoked_is_tenant_not_member_before_signing(env):
    member(env, tenant_master(revokedBefore=50))
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.TENANT_NOT_MEMBER and not env.sent


def test_no_lease_a_membership_ending_before_expire_is_still_a_member(env):
    member(env, expires=int(time.time() * 1000) + 60_000)
    inv = _member_create(env)
    assert tx_of(env)["$i"]["owner"]["tenant"]["id"] == inv.tenant.id


def test_no_lease_a_record_past_expires_is_still_a_member_a_tenancy_invoice(env):
    member(env, expires=int(time.time() * 1000) - 1)
    inv = _member_create(env)
    assert inv.tenant is not None and tx_of(env)["$i"]["owner"]["tenant"]["id"] == inv.tenant.id


def test_an_asset_the_tenancy_does_not_invoice_is_validation_before_signing(env):
    member(env)
    with pytest.raises(VarnirError) as e:
        env.client.create_invoice(chain="niles", name="x", amount="1")
    assert e.value.code == VarnirErrorCode.VALIDATION
    assert "does not invoice TRX-NILE:#native" in e.value.message and not env.sent


def test_a_sub_tenancy_member_is_refused(env):
    member(env, tenant_master(parentId="pp" * 32))
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_an_older_membership_record_that_names_no_tenancy_is_validation(env):
    member(env, m=None)
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_an_unreadable_identity_or_tenancy_signs_nothing_retryable(env):
    member(env)
    env.unreadable.add(ID)
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE
    env.unreadable.discard(ID)
    env.unreadable.add(TENANT)
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.NODE_UNREACHABLE and not env.sent


def test_a_members_wallet_with_its_own_tenancys_deposit_fee_takes_the_invoice_another_tenancys_does_not(env):
    member(env)
    env.wallets = [wallet(W1), wallet(W2)]
    env.streams[W1] = wallet_doc(W1, depositFeeRule={"tenantId": "other"})
    env.streams[W2] = wallet_doc(W2, depositFeeRule={"tenantId": TENANT})
    inv = _member_create(env)
    assert inv.wallet_id == W2
    assert [t["$tx"]["$o"]["wallet"]["$stream"] for t in env.sent] == [W2]


def test_the_ledger_refusing_a_member_signed_create_is_contract_rejected(env):
    member(env)
    env.refusals = [
        "Invoices - this tenancy approves each invoice: name your shard in $i.tenant, signed by the "
        "tenancy's key (its gateway), or ask the tenancy to allow member-signed invoices"
    ]
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.CONTRACT_REJECTED
    assert e.value.message.startswith("This identity belongs to a tenancy that does not allow member-signed invoices")


def test_a_member_signed_retry_finds_its_first_invoice_after_the_tenancy_turned_member_signed_off(env):
    member(env)
    fixed = int(time.time() * 1000) + 120_000
    env.lose_reply = 1
    with pytest.raises(VarnirError):
        _member_create(env, fixed_expire_at=fixed)
    env.streams[TENANT] = tenant_master(rule={})
    inv = _member_create(env, fixed_expire_at=fixed)
    assert inv.id == invoice_id_of(env.umid(1)) and len(env.sent) == 1


def test_a_tenancy_not_in_membership_signing_gets_its_own_wording(env):
    member(env, tenant_master(signing={"mode": "live"}))
    with pytest.raises(VarnirError) as e:
        _member_create(env)
    assert e.value.code == VarnirErrorCode.VALIDATION
    assert "signs every transaction itself" in e.value.message


def test_without_a_token_a_member_refusal_comes_before_any_wallet_is_claimed(env):
    member(env, tenant_master(rule={}))
    env.wallets = []
    with pytest.raises(VarnirError) as e:
        _member_create(env, new_wallet=True)
    assert e.value.code == VarnirErrorCode.VALIDATION and env.claimed == []


# -- pay_invoice (Varnir.CryptoTransfer payinvoice) ------------------------------

PAY_INV = "e5" * 32
MERCHANT = "9d" * 32
MERCHANT_WALLET = "a7" * 32
TRANSFER = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f"


def _pay_world(env: Env, *, balance: str = "5000000", **invoice_extra: Any) -> None:
    key = invoice_index_key("TRX-NILE", USDT, "2500000")
    env.streams[PAY_INV] = {
        "kind": "varnir.invoice", "state": "open", "creator": MERCHANT, "wallet": MERCHANT_WALLET,
        "key": key, "network": "TRX-NILE", "token": USDT, "amount": "2500000",
        "expires": int(time.time() * 1000) + 3_600_000, "tenantId": None, **invoice_extra,
    }
    env.streams[MERCHANT_WALLET] = {"openInvoices": {key: {"invoiceId": PAY_INV, "expires": 9_999_999_999_999}}}
    env.streams[ID] = {"layer2": {"TRX-NILE": {USDT: {"balance": balance}}}}


def test_pay_invoice_builds_signs_and_sends_the_payinvoice(env):
    _pay_world(env)
    result = env.client.pay_invoice(PAY_INV)
    tx = tx_of(env)
    assert list(tx) == ["$namespace", "$contract", "$entry", "$i", "$o", "$expire"]
    assert tx["$contract"] == TRANSFER + "@1" and tx["$entry"] == "payinvoice"
    assert tx["$i"] == {"owner": {
        "$stream": ID, "network": "TRX-NILE", "token": USDT, "amount": "2500000", "invoiceId": PAY_INV, "ref": PAY_INV,
    }}
    assert tx["$o"] == {"invoice": {"$stream": PAY_INV}, "wallet": {"$stream": MERCHANT_WALLET}, "to": {"$stream": MERCHANT}}
    assert list(env.sent[0]["$sigs"]) == [ID] and not env.api
    assert (result.invoice_id, result.umid, result.held, result.hold, result.proposal) == (
        PAY_INV, env.umid(1), False, None, None,
    )


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda e: e.streams.pop(PAY_INV), VarnirErrorCode.NOT_FOUND),
        (lambda e: e.unreadable.add(PAY_INV), VarnirErrorCode.NODE_UNREACHABLE),
        (lambda e: e.streams[PAY_INV].update(creator=ID), VarnirErrorCode.VALIDATION),
        (lambda e: e.streams[PAY_INV].update(state="paid"), VarnirErrorCode.ALREADY_SETTLED),
        (lambda e: e.streams[PAY_INV].update(expires=1), VarnirErrorCode.ALREADY_SETTLED),
        (lambda e: e.streams[MERCHANT_WALLET].update(openInvoices={}), VarnirErrorCode.ALREADY_SETTLED),
        (
            lambda e: next(iter(e.streams[MERCHANT_WALLET]["openInvoices"].values())).update(reserved="h" * 64),
            VarnirErrorCode.VALIDATION,
        ),
        (lambda e: e.streams[ID].update(layer2={}), VarnirErrorCode.INSUFFICIENT_BALANCE),
    ],
)
def test_pay_invoice_refuses_before_signing(env, mutate, code):
    _pay_world(env)
    mutate(env)
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code == code and not env.sent


def test_pay_invoice_wants_a_64_hex_id(env):
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice("nope")
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent


def test_pay_invoice_lost_reply_after_a_transport_failure_is_paid_or_unknown(env):
    _pay_world(env)
    env.refusals = ["CryptoTransfer - the invoice is not open"]
    env.refusals_after_transport_failure = True
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN

    # The first node did commit the payment: the fresh read says this identity paid it.
    env.refusals = ["CryptoTransfer - the invoice is not open"]
    orig = env.client._submit

    def commit_then_refuse(tx, **kw):
        env.streams[PAY_INV].update(state="paid", paidBy=ID)
        return orig(tx, **kw)

    env.client._submit = commit_then_refuse
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code == VarnirErrorCode.ALREADY_SETTLED


def test_pay_invoice_a_plain_refusal_passes_through(env):
    _pay_world(env)
    env.refusals = ["CryptoTransfer - payInvoice is not enabled"]
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code != VarnirErrorCode.OUTCOME_UNKNOWN


def test_pay_invoice_without_a_transaction_id_is_outcome_unknown(env):
    _pay_world(env)
    env.no_umid = True
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code == VarnirErrorCode.OUTCOME_UNKNOWN


def test_send_never_routes_to_payinvoice(env):
    import inspect

    from varnir import client as client_module

    assert "payinvoice" not in inspect.getsource(client_module)


# -- pay_invoice: tenancy invoices and tenancy member payers (stage B) -------------

def _tenancy_pay_world(env: Env, *, member_payer: bool = False, balance: str = "5000000", price: Any = 5, **master_extra: Any):
    """A tenancy invoice (the creator's shard S of TENANT) and, optionally, a payer who is a member of it."""
    from varnir.client import LedgerKey
    from varnir.tenant_tag import COPY_EPOCH, shard_index_for, shard_stream_id, tenant_member_hash

    master = tenant_master(**master_extra)
    master["feeConfig"]["rates"] = {"transfer": {"bps": 10, "flat": "1000"}}  # t = 3500 on 2500000
    env.streams[TENANT] = master
    shard = shard_stream_id(TENANT, shard_index_for(MERCHANT, master["feeConfig"]))
    copy = {
        "epoch": COPY_EPOCH, "validUntil": int(time.time() * 1000) + DAY, "tenantId": TENANT, "seq": 1,
        "feeConfig": master["feeConfig"], "suspended": False,
        "creditPrices": {"invoice.service": price} if price is not None else {},
    }
    env.streams[shard] = {"kind": "varnir.tenant.shard", "tenantId": TENANT, "index": shard_index_for(MERCHANT, master["feeConfig"]), "copy": copy}
    _pay_world(
        env, balance=balance, tenantId=TENANT,
        fees={"service": {"bps": 100, "min": "250000", "flat": "0"}, "deposit": None},
    )
    if member_payer:
        env.streams[ID]["tm"] = {
            "h": tenant_member_hash(master, ID), "issued": 10,
            "expires": int(time.time() * 1000) + 10 * DAY, "m": TENANT,
        }
    owner = LedgerKey(public_key="pk", key_type="secp256k1", stake=100, label=None, umid=None, expire=None, scopes=[], policy=None)
    env.key = owner
    env.client.find_ledger_key = lambda _pk: env.key
    # The tag-free switch (M-B): OFF unless a test sets it; an Exception makes the read raise. Never a real node read.
    env.tag_free = False
    env.tag_free_reads = []

    def _switch(*, fresh: bool = False) -> bool:
        env.tag_free_reads.append(fresh)
        if isinstance(env.tag_free, Exception):
            raise env.tag_free
        return env.tag_free

    env.client.read_tag_free_fees_on = _switch
    return shard


def _set_key(env: Env, **changes: Any) -> None:
    import dataclasses

    env.key = dataclasses.replace(env.key, **changes)


def test_pay_invoice_a_tenancy_invoice_names_the_creators_shard(env):
    shard = _tenancy_pay_world(env)
    result = env.client.pay_invoice(PAY_INV)
    tx = tx_of(env)
    assert tx["$o"] == {
        "invoice": {"$stream": PAY_INV}, "wallet": {"$stream": MERCHANT_WALLET}, "to": {"$stream": MERCHANT},
        "invoiceTenant": {"$stream": shard},
    }
    assert "tenant" not in tx["$i"]["owner"]
    assert env.labels == [TENANT], "the invoice's tenancy family enters it"
    assert (result.service_fee, result.payer_fee, result.shard_ids) == ("250000", "0", {"invoice": shard})


def test_pay_invoice_a_member_of_the_invoices_tenancy_always_pays_tagged(env):
    shard = _tenancy_pay_world(env, member_payer=True)
    result = env.client.pay_invoice(PAY_INV)
    tx = tx_of(env)
    tag = tx["$i"]["owner"]["tenant"]
    assert tx["$entry"] == "payinvoice" and tag["id"] == TENANT and tag["maxFee"] == result.payer_fee
    assert tx["$i"]["owner"]["invoiceId"] == PAY_INV and tx["$i"]["owner"]["ref"] == PAY_INV
    assert tx["$o"]["invoiceTenant"] == {"$stream": shard} and tx["$o"]["invoice"] == {"$stream": PAY_INV}
    assert result.shard_ids["invoice"] == shard and result.shard_ids["payer"] == tx["$o"]["tenant"]["$stream"]
    assert result.payer_fee == "3500" and env.labels == [TENANT]


def test_pay_invoice_a_member_pays_a_hub_invoice_tagged_too(env):
    _tenancy_pay_world(env, member_payer=True)
    env.streams[PAY_INV].update(tenantId=None, fees=None)
    # A hub invoice is not the member's own tenancy: the member must name it (decision Q2).
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV)
    assert e.value.code == VarnirErrorCode.VALIDATION and not env.sent
    result = env.client.pay_invoice(PAY_INV, tenant={"id": TENANT})
    assert tx_of(env)["$i"]["owner"]["tenant"]["id"] == TENANT and "invoiceTenant" not in tx_of(env)["$o"]
    assert result.service_fee == "0" and result.payer_fee == "3500"


def _refused(env: Env, code: str, *, text: Any = None, **kw: Any) -> VarnirError:
    with pytest.raises(VarnirError) as e:
        env.client.pay_invoice(PAY_INV, **kw)
    assert e.value.code == VarnirErrorCode[code] and not env.sent, "nothing was signed"
    if text:
        assert text in e.value.message
    return e.value


def test_pay_invoice_an_empty_policy_object_on_the_key_cannot_pay_tagged(env):
    _tenancy_pay_world(env, member_payer=True)
    _set_key(env, policy={})
    _refused(env, "VALIDATION", text="spending policy cannot send a payment tagged")


def test_pay_invoice_a_malformed_tenancy_invoice_pays_untagged_with_no_invoice_tenant(env):
    _tenancy_pay_world(env)
    env.streams[PAY_INV]["fees"] = None
    env.client.pay_invoice(PAY_INV)
    tx = tx_of(env)
    assert "invoiceTenant" not in tx["$o"] and "tenant" not in tx["$i"]["owner"]


def test_pay_invoice_a_tenancy_that_cannot_price_the_payment_is_refused_before_signing(env):
    _tenancy_pay_world(env, price=None)
    _refused(env, "NODE_UNREACHABLE", text="cannot price this payment now")


def test_pay_invoice_a_creator_shard_that_cannot_be_worked_out_is_refused_before_signing(env):
    shard = _tenancy_pay_world(env)
    del env.streams[shard]
    del env.streams[TENANT]
    _refused(env, "NODE_UNREACHABLE", text="could not be worked out")


def test_pay_invoice_a_tenancy_payment_that_would_need_co_signing_is_refused_before_signing(env):
    _tenancy_pay_world(env)
    _set_key(env, policy={"coSignOver": "0"})
    _refused(env, "VALIDATION", text="needs a co-signer's or the treasury's approval")


def test_pay_invoice_a_treasury_payment_that_needs_approval_is_refused_before_signing(env):
    _tenancy_pay_world(env)
    env.streams[ID].update(hasTreasury=True, requiresTreasury="0")
    _set_key(env, stake=50)
    _refused(env, "VALIDATION", text="needs a co-signer's or the treasury's approval")


def test_pay_invoice_a_governed_key_cannot_pay_tagged(env):
    _tenancy_pay_world(env, member_payer=True)
    _set_key(env, policy={"coSignOver": "999999999999"})
    _refused(env, "VALIDATION", text="spending policy cannot send a payment tagged")


def test_pay_invoice_a_key_that_is_not_listed_is_a_retryable_refusal(env):
    _tenancy_pay_world(env)
    env.client.find_ledger_key = lambda _pk: None
    _refused(env, "NODE_UNREACHABLE", text="Nothing was signed")


# -- M-B: tag-free fees on, a member's tagged payment is held, not refused ----------------
# the held-fee decision for policy members; the TypeScript SDK first.


def test_mb_a_policy_key_pays_tagged_with_the_switch_on_and_is_refused_off_reading_it_fresh(env):
    _tenancy_pay_world(env, member_payer=True)
    _set_key(env, stake=0, policy={"rules": {}})
    _refused(env, "VALIDATION", text="spending policy cannot send a payment tagged")
    assert env.tag_free_reads == [True], "read fresh, just before signing"
    env.tag_free = True
    result = env.client.pay_invoice(PAY_INV)
    tx = tx_of(env)
    assert tx["$entry"] == "payinvoice" and tx["$i"]["owner"]["tenant"]["id"] == TENANT
    assert tx["$i"]["owner"]["tenant"]["maxFee"] == result.payer_fee == "3500"
    assert env.tag_free_reads == [True, True]


@pytest.mark.parametrize("how", ["treasury", "cosign"])
def test_mb_a_tagged_payment_that_needs_approval_is_sent_with_the_switch_on_refused_off(env, how):
    _tenancy_pay_world(env, member_payer=True)
    if how == "treasury":
        env.streams[ID].update(hasTreasury=True, requiresTreasury="1000")
        _set_key(env, stake=0)
    else:
        _set_key(env, stake=0, policy={"coSignOver": "1000"})
    _refused(env, "VALIDATION")
    env.tag_free = True
    env.client.pay_invoice(PAY_INV)
    assert len(env.sent) == 1 and tx_of(env)["$i"]["owner"]["tenant"]["id"] == TENANT


def test_mb_a_switch_read_that_fails_is_off(env):
    _tenancy_pay_world(env, member_payer=True)
    _set_key(env, stake=0, policy={"rules": {}})
    env.tag_free = RuntimeError("no node answered")
    _refused(env, "VALIDATION", text="spending policy cannot send a payment tagged")


def test_mb_an_untagged_tenancy_invoice_payment_that_needs_approval_stays_refused_and_reads_no_switch(env):
    _tenancy_pay_world(env)
    env.streams[ID].update(hasTreasury=True, requiresTreasury="1000")
    _set_key(env, stake=0)
    env.tag_free = True
    _refused(env, "VALIDATION", text="a tenancy invoice")
    assert env.tag_free_reads == []


def test_mb_the_owner_keys_member_payment_never_reads_the_switch(env):
    _tenancy_pay_world(env, member_payer=True)
    env.tag_free = True
    env.client.pay_invoice(PAY_INV)
    assert len(env.sent) == 1 and env.tag_free_reads == []


def test_mb_a_raised_payment_reports_the_escrowed_fee_and_invoice_on_its_proposal(env, monkeypatch):
    _tenancy_pay_world(env, member_payer=True)
    env.streams[ID].update(hasTreasury=True, requiresTreasury="1000")
    _set_key(env, stake=0)
    env.tag_free = True
    prop = "f1" * 32
    escrow = {"state": "held", "shard": "5" * 64, "tenantId": TENANT, "fee": "3500", "asset": "TRX-NILE:#native"}
    doc = {
        "requiresTreasury": True, "umid": "ab" * 32, "entry": "payinvoice", "request": {"$stream": ID},
        "recipient": {"stream": MERCHANT}, "invoice": {"id": PAY_INV, "wallet": MERCHANT_WALLET},
        "tenantFee": escrow, "expiresAt": "2099-01-01T00:00:00.000Z",
    }
    from varnir import client as client_module

    real_submit = client_module.send_to_stream_node

    def submit(nodes, body, **kw):
        out = real_submit(nodes, body, **kw)
        return {**out, "$streams": {"new": [{"id": prop}]}}

    monkeypatch.setattr("varnir.client.send_to_stream_node", submit)
    monkeypatch.setattr(env.client, "_read_created_stream", lambda sid, _umid: doc if sid == prop else {})
    result = env.client.pay_invoice(PAY_INV)
    assert result.proposal.id == prop and result.proposal.entry == "payinvoice"
    assert result.proposal.tenant_fee == escrow
    assert result.proposal.invoice == {"id": PAY_INV, "wallet": MERCHANT_WALLET}
    assert not result.held


def test_pay_invoice_a_member_of_a_live_signing_tenancy_needs_its_gateway(env):
    _tenancy_pay_world(env, member_payer=True, signing={"mode": "live"})
    from varnir.tenant_tag import tenant_member_hash

    env.streams[ID]["tm"]["h"] = tenant_member_hash(env.streams[TENANT], ID)
    _refused(env, "TENANT_NEEDS_GATEWAY", text="Nothing was signed")


def test_pay_invoice_a_suspended_tenancys_member_is_refused_before_signing(env):
    _tenancy_pay_world(env, member_payer=True, suspended=True)
    _refused(env, "CONTRACT_REJECTED", text="Nothing was signed")


def test_pay_invoice_a_revoked_member_pays_untagged(env):
    _tenancy_pay_world(env, member_payer=True, revokedBefore=10)
    env.client.pay_invoice(PAY_INV)
    assert "tenant" not in tx_of(env)["$i"]["owner"]


def test_pay_invoice_a_balance_that_cannot_cover_the_members_fee_is_refused(env):
    _tenancy_pay_world(env, member_payer=True, balance="2500000")
    _refused(env, "INSUFFICIENT_BALANCE", text="tenancy fee")


def test_pay_invoice_as_member_refuse_signs_nothing_for_a_member(env):
    _tenancy_pay_world(env, member_payer=True)
    _refused(env, "VALIDATION", text="not available here yet", as_member="refuse")


def test_pay_invoice_as_member_refuse_still_pays_a_non_member(env):
    _tenancy_pay_world(env)
    env.client.pay_invoice(PAY_INV, as_member="refuse")
    assert env.sent


def test_pay_invoice_names_a_tenancy_by_a_64_hex_id_only(env):
    _tenancy_pay_world(env)
    _refused(env, "VALIDATION", tenant={"id": "nope"})
    _refused(env, "VALIDATION", as_member="sometimes")
