"""Cross-language conformance: the REQUEST bodies this SDK sends.

``tests/vectors/requests.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-requests.ts``. ``core.json`` pins what the SDKs
COMPUTE; this pins what they SEND - verb, path and body, byte for byte after
the run-varying fields (``$sigs``, ``$expire``) are placeholdered out exactly
the way the generator does it.

Scoped to the repeat-payment guard's four new records
(``send.toIdentity.ref``, ``send.toIdentity.repeat``,
``send.toExternalAddress.ref``, ``transferOnLedger.ref``), plus the payout
speed's ``send.toExternalAddress.speed`` (withdrawal and speed record): this port has no
broader request-recorder test yet, so this drives just those four through the
same fake-transport pattern ``test_tx_references.py`` uses, and asserts the
POST body matches its named vector exactly. Plus the invoice reads
(``listInvoices``, ``getInvoice``), whose vectors pin the signed
``X-Varnir-*`` headers the route now requires.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.error
from pathlib import Path
from typing import Any, Dict, List

import pytest

from varnir.client import VarnirClient
from varnir.errors import VarnirError, VarnirErrorCode

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
OTHER = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
EXTERNAL_ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
CHAIN = "niles"

VECTORS = json.loads((Path(__file__).parent / "vectors" / "requests.json").read_text())


def _vector_body(method: str) -> Dict[str, Any]:
    """The one POST body recorded for ``method`` (the GET probes have none)."""
    # The transaction body: an on-ledger transfer's own-stream node read (POST /a/stream) also has one.
    bodies = [r["body"] for r in VECTORS["requests"] if r["method"] == method and "body" in r and r["path"] != "/a/stream"]
    assert len(bodies) == 1, f"expected exactly one body vector for {method!r}, got {len(bodies)}"
    return bodies[0]


def _normalise(body: Dict[str, Any]) -> Dict[str, Any]:
    """Mirror generate-requests.ts's ``normalise``: substitute identities and
    placeholder the fields that change every run ($sigs values, $expire)."""
    raw = json.dumps(body).replace(ID, "{identity}").replace(OTHER, "{other}")
    parsed = json.loads(raw)

    def walk(value: Any, key: Any = None) -> Any:
        if key == "$sigs" and isinstance(value, dict):
            return {k: "{sig}" for k in value}
        if key == "$expire":
            return "{expire}"
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v, k) for k, v in value.items()}
        return value

    return walk(parsed)


@pytest.fixture
def sent(monkeypatch) -> List[Dict[str, Any]]:
    """Captures the serialised bodies this SDK actually submits."""
    bodies: List[Dict[str, Any]] = []

    def _submit(_nodes, body, **_kw):
        bodies.append(json.loads(body) if isinstance(body, str) else body)
        return {"$umid": "umid-1", "$summary": {"vote": 3, "commit": 1}, "$streams": {"new": []}}

    def _get(_gateways, _path, **_kw):
        # Every lookup send() makes before an L1 fallback is answered "not
        # found" - the same as the TypeScript recorder's 404 for an address
        # it does not know, which is what routes send.toExternalAddress.ref
        # to the L1 path rather than a ledger transfer.
        raise VarnirError(VarnirErrorCode.NOT_FOUND, "not found")

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
    monkeypatch.setattr("varnir.client.gateway_get", _get)
    return bodies


@pytest.fixture
def client(sent) -> VarnirClient:
    return VarnirClient(identity=ID, private_key=KEY)


def test_send_to_identity_with_ref_matches_typescript(client, sent):
    client.send(chain=CHAIN, to=OTHER, amount="1.5", ref="inv-42")
    assert _normalise(sent[-1]) == _vector_body("send.toIdentity.ref")


def test_send_to_identity_with_repeat_matches_typescript(client, sent):
    client.send(chain=CHAIN, to=OTHER, amount="1.5", ref="inv-42", repeat=True)
    assert _normalise(sent[-1]) == _vector_body("send.toIdentity.repeat")


def test_send_to_external_address_with_ref_matches_typescript(client, sent):
    client.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1.5", ref="inv-42")
    assert _normalise(sent[-1]) == _vector_body("send.toExternalAddress.ref")


def test_transfer_on_ledger_with_ref_matches_typescript(client, sent):
    client.transfer_on_ledger(to_identity=OTHER, chain=CHAIN, amount="1.5", ref="inv-42")
    assert _normalise(sent[-1]) == _vector_body("transferOnLedger.ref")


def test_ref_outside_1_to_256_chars_raises_validation_before_any_request(client, sent):
    with pytest.raises(VarnirError) as excinfo:
        client.send(chain=CHAIN, to=OTHER, amount="1.5", ref="")
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert not sent, "ref validation must fail before any request is issued"

    with pytest.raises(VarnirError) as excinfo:
        client.transfer_on_ledger(to_identity=OTHER, chain=CHAIN, amount="1.5", ref="x" * 257)
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert not sent


def _vector(method: str) -> Dict[str, Any]:
    """The one recorded request for ``method``."""
    matches = [r for r in VECTORS["requests"] if r["method"] == method]
    assert len(matches) == 1, f"expected exactly one vector for {method!r}, got {len(matches)}"
    return matches[0]


@pytest.mark.parametrize(
    ("method", "call"),
    [
        ("listInvoices", lambda c: c.list_invoices()),
        ("getInvoice", lambda c: c.get_invoice("INV123")),
    ],
)
def test_invoice_reads_are_signed_like_typescript(client, monkeypatch, method, call):
    """``GET /api/users/:id/invoices`` requires a signature: identity ids are
    public, so an unsigned read would expose every merchant's invoices."""
    from varnir.signing import public_key_for_private_key, verify_payload

    captured: List[Any] = []

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return b'[{"id": "INV123", "amount": "1", "currency": "USDT", "paid": true}]'

    def _urlopen(request, timeout=None):
        captured.append(request)
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    result = call(client)

    vector = _vector(method)
    assert len(captured) == 1
    request = captured[0]
    assert request.get_method() == vector["verb"]
    assert request.full_url.endswith(vector["path"].replace("{identity}", ID))
    headers = {k.lower(): v for k, v in request.header_items()}
    assert sorted(headers) == sorted(h.lower() for h in vector["headers"])
    assert headers["x-varnir-api-key"] == public_key_for_private_key(KEY)
    assert request.data is None
    message = f"GET /api/users/:id/invoices\n{headers['x-varnir-timestamp']}\n"
    assert verify_payload(message, headers["x-varnir-signature"], headers["x-varnir-api-key"])
    if method == "getInvoice":
        assert result is not None and result.id == "INV123" and result.paid is True
    else:
        assert [i.id for i in result] == ["INV123"]


SPEED_METHOD = "send.toExternalAddress.speed"
SPEED_UMID = "c0ffee".ljust(64, "0")


def test_send_with_explicit_speed_matches_typescript(monkeypatch):
    """``send.toExternalAddress.speed``: the one recorded case whose withdrawal
    the generator ANSWERS (as a plain committed transfer, no new streams), so
    the speed record that follows it is reached. The withdrawal's ``$tx`` is
    identical to an unspeeded send's; the second write is the signed
    ``POST /api/withdrawals/speed`` with body ``{umid, speed}``."""
    from varnir.signing import public_key_for_private_key, verify_payload

    bodies: List[Dict[str, Any]] = []
    captured: List[Any] = []

    def _submit(_nodes, body, **_kw):
        bodies.append(json.loads(body))
        return {"$umid": SPEED_UMID, "$summary": {"commit": 1}, "$streams": {"new": [], "updated": []}}

    def _get(_gateways, _path, **_kw):
        raise VarnirError(VarnirErrorCode.NOT_FOUND, "not found")

    class _Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return b'{"ok":true,"recorded":true}'

    def _urlopen(request, timeout=None):
        captured.append(request)
        return _Response()

    def _node_read(url, *, body, timeout):
        # The W2 own-tenancy read before an L1 withdrawal; unanswered, as in the
        # generator: the sender is treated as a hub user (plain withdrawal).
        raise urllib.error.URLError("not answered")

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
    monkeypatch.setattr("varnir.client.gateway_get", _get)
    monkeypatch.setattr("varnir.transport._request", _node_read)
    monkeypatch.setattr("urllib.request.urlopen", _urlopen)

    client = VarnirClient(identity=ID, private_key=KEY)
    result = client.send(chain=CHAIN, to=EXTERNAL_ADDRESS, amount="1.5", speed="instant")
    assert result.speed == "instant" and result.speed_recorded is True

    assert len(bodies) == 1
    withdrawal = [
        r["body"] for r in VECTORS["requests"]
        if r["method"] == SPEED_METHOD and r["base"] == "gateway" and "body" in r and r["path"] != "/a/stream"
    ]
    assert len(withdrawal) == 1
    assert _normalise(bodies[0]) == withdrawal[0]
    # ...and it is exactly the unspeeded send's withdrawal.
    assert withdrawal[0] == _vector_body("send.toExternalAddress")
    # The speed is never signed into the withdrawal.
    assert "speed" not in json.dumps(bodies[0])

    writes = [r for r in VECTORS["requests"] if r["method"] == SPEED_METHOD and r["base"] == "api"]
    assert len(writes) == 1
    vector = writes[0]
    assert len(captured) == 1
    request = captured[0]
    assert request.get_method() == vector["verb"]
    assert request.full_url == f"{client.config.api_base_url.rstrip('/')}{vector['path']}"
    # Byte-exact: what JSON.stringify({umid, speed}) produced in the reference.
    assert request.data.decode("utf-8") == json.dumps(vector["body"], separators=(",", ":"))
    headers = {k.lower(): v for k, v in request.header_items()}
    assert sorted(headers) == sorted(h.lower() for h in vector["headers"])
    assert headers["content-type"] == "application/json"
    assert headers["x-varnir-api-key"] == public_key_for_private_key(KEY)
    message = f"POST /api/withdrawals/speed\n{headers['x-varnir-timestamp']}\n{request.data.decode('utf-8')}"
    assert verify_payload(message, headers["x-varnir-signature"], headers["x-varnir-api-key"])


HELD_TRANSFER_METHOD = "confirmTransfer.heldTransfer"
HELD_TRANSFER_PROPOSAL = "PROPXFER"


def _held_transfer_doc(**overrides: Any) -> Dict[str, Any]:
    """The proposal the generator answers for ``confirmTransfer.heldTransfer``."""
    doc = {
        "requiresTreasury": True,
        "umid": "UMIDRAISE",
        "entry": "transfer",
        "request": {"$stream": ID, "network": "TRX-NILE", "token": "#native", "amount": "1500000"},
        "recipient": {"stream": OTHER, "wallet": "WALLETSTREAM1", "toAddress": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"},
        "proposedBy": "f" * 64,
        "expiresAt": "2099-01-01T00:00:00.000Z",
    }
    doc.update(overrides)
    return doc


def _answer_held_transfer_reads(monkeypatch, doc: Dict[str, Any]) -> List[str]:
    """Answers the three reads a confirm makes, the way the generator does:
    the proposal, the identity meta (this key at stake 80) and the identity
    state. Returns the paths read, in order."""
    from varnir.keys import on_wire_public_key
    from varnir.signing import public_key_for_private_key

    reads: List[str] = []
    wire = on_wire_public_key(public_key_for_private_key(KEY))

    def _get(_gateways, path, **_kw):
        reads.append(path)
        if path == f"/console/stream/{HELD_TRANSFER_PROPOSAL}":
            return doc
        if path in (f"/console/stream/{ID}%3Astream", f"/console/stream/{ID}:stream"):
            return {"authorities": [{"public": wire, "type": "secp256k1", "stake": 80, "label": "treasury"}]}
        if path == f"/console/stream/{ID}":
            return {"restrictions": {}}
        raise VarnirError(VarnirErrorCode.NOT_FOUND, "not found")

    monkeypatch.setattr("varnir.client.gateway_get", _get)
    return reads


def test_confirm_of_a_held_transfer_matches_typescript(client, sent, monkeypatch):
    """The confirm names the stored recipient stream on ``$o.to`` - the
    contract credits it and refuses a confirm naming any other stream."""
    _answer_held_transfer_reads(monkeypatch, _held_transfer_doc())
    client.confirm_transfer(HELD_TRANSFER_PROPOSAL)
    assert len(sent) == 1
    assert _normalise(sent[-1]) == _vector_body(HELD_TRANSFER_METHOD)
    assert sent[-1]["$tx"]["$o"]["to"] == {"$stream": OTHER}


def test_confirm_of_a_legacy_transfer_proposal_is_refused_before_sending(client, sent, monkeypatch):
    doc = _held_transfer_doc()
    del doc["recipient"]
    _answer_held_transfer_reads(monkeypatch, doc)
    with pytest.raises(VarnirError) as excinfo:
        client.confirm_transfer(HELD_TRANSFER_PROPOSAL)
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert "proposal predates recipient storage; void and resubmit" in str(excinfo.value)
    assert not sent


@pytest.mark.parametrize(
    "state,named",
    [("held", True), ("paid", False), ("refunded", False)],
)
def test_confirm_names_the_escrowed_tenancy_fee_shard(client, sent, monkeypatch, state, named):
    """R2 (tag-free tenancy fees): a proposal holding its fee in escrow names
    that shard on ``$o.tenant``; the ledger refuses a confirm without it."""
    shard = "5" * 64
    _answer_held_transfer_reads(monkeypatch, _held_transfer_doc(tenantFee={"state": state, "shard": shard, "fee": "12"}))
    client.confirm_transfer(HELD_TRANSFER_PROPOSAL)
    outputs = sent[-1]["$tx"]["$o"]
    assert list(outputs) == (["approved", "to", "tenant"] if named else ["approved", "to"])
    if named:
        assert outputs["tenant"] == {"$stream": shard}


# -- createInvoice(new_wallets=...) -------------------------------------------


def _capture_invoice_posts(monkeypatch) -> List[Any]:
    """Answers every POST /api/invoices with a fixed invoice, recording it."""
    captured: List[Any] = []

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return b'{"id": "INV1", "url": "/pay/INV1"}'

    def _urlopen(request, timeout=None):
        captured.append(request)
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    return captured


def _fake_claims(monkeypatch, client) -> List[Any]:
    """Answers every pool claim with a wallet named after its chain, recording
    (chain, key_method). The AssignOwner transaction itself goes through the
    real signing path into the ``sent`` fixture."""
    calls: List[Any] = []

    def _claim(config, key_method):
        calls.append((config.alias, key_method))
        n = sum(1 for alias, _ in calls if alias == config.alias)
        # A fresh id on every re-claim, as the gateway's lease gives.
        suffix = "" if n == 1 else f"-{n}"
        return {
            "id": f"W-{config.alias}{suffix}",
            "address": f"addr-{config.alias}",
            "key_method": key_method,
        }

    monkeypatch.setattr(client, "_claim_from_any_gateway", _claim)
    return calls


def _refuse_assignments(monkeypatch, sent, messages: List[str]) -> None:
    """The ledger refuses the first ``len(messages)`` transactions, one message
    each, then commits; every body is still recorded in ``sent``."""
    from varnir.errors import classify_rejection_message

    def _submit(_nodes, body, **_kw):
        sent.append(json.loads(body) if isinstance(body, str) else body)
        if len(sent) <= len(messages):
            message = messages[len(sent) - 1]
            raise VarnirError(classify_rejection_message(message), message)
        return {"$umid": "umid-1", "$summary": {"vote": 3, "commit": 1}, "$streams": {"new": []}}

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)


def test_create_scanner_invoice_without_new_wallets_matches_typescript(client, monkeypatch):
    """The plain body is unchanged: no ``newWallets`` key at all."""
    captured = _capture_invoice_posts(monkeypatch)
    invoice = client.create_scanner_invoice(wallet_ids=[EXTERNAL_ADDRESS], name="Invoice 1", amount="1.5")

    vector = _vector("createInvoice")
    body = captured[0].data.decode("utf-8")
    assert "newWallets" not in body
    assert _normalise(json.loads(body)) == vector["body"]
    # Byte-for-byte, in the reference client's key order.
    assert body == json.dumps(
        json.loads(json.dumps(vector["body"]).replace("{identity}", ID)),
        separators=(",", ":"),
    )
    assert invoice.wallets is None


def test_create_scanner_invoice_new_wallets_creates_one_per_distinct_chain(client, sent, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    captured = _capture_invoice_posts(monkeypatch)
    calls = _fake_claims(monkeypatch, client)

    invoice = client.create_scanner_invoice(
        # "SEP" is the same network as "sep" (its ledger code), so it is dropped.
        new_wallets=CreateInvoiceNewWallets(chains=["sep", "niles", "SEP"]),
        name="Invoice 1",
        amount="1.5",
        currency="USDT",
    )

    assert calls == [("sep", "standard"), ("niles", "standard")]
    # Both wallets are assigned in ONE ledger transaction, in chain order.
    assert len(sent) == 1
    assert sent[0]["$tx"]["$o"] == {"wallet": {"$stream": "W-sep"}, "wallet2": {"$stream": "W-niles"}}
    assert list(sent[0]["$sigs"]) == [ID]
    body = captured[0].data.decode("utf-8")
    parsed = json.loads(body)
    assert parsed["walletIds"] == ["W-sep", "W-niles"]
    assert list(parsed)[-1] == "newWallets" and parsed["newWallets"] is True
    assert body.endswith(',"newWallets":true}')
    assert [w.id for w in invoice.wallets] == ["W-sep", "W-niles"]
    assert invoice.url.endswith("/pay/INV1")


def test_create_scanner_invoice_lost_after_the_wallets_were_assigned_names_the_wallet(client, sent, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    _fake_claims(monkeypatch, client)

    def down(*_args, **_kw):
        raise urllib.error.URLError("connection reset")

    monkeypatch.setattr("urllib.request.urlopen", down)
    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(new_wallets=CreateInvoiceNewWallets(chains=["niles"]), name="x", amount="1")
    assert len(sent) == 1
    assert excinfo.value.code is VarnirErrorCode.NODE_UNREACHABLE
    assert excinfo.value.retryable is False
    assert excinfo.value.wallet_id == "W-niles"


def test_create_scanner_invoice_answered_without_an_invoice_names_the_wallet(client, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    _fake_claims(monkeypatch, client)
    monkeypatch.setattr(client, "_api_signed", lambda *_a, **_k: {})
    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(new_wallets=CreateInvoiceNewWallets(chains=["niles"]), name="x", amount="1")
    assert excinfo.value.retryable is False
    assert excinfo.value.wallet_id == "W-niles"


def test_create_scanner_invoice_new_wallets_passes_the_key_method(client, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    _capture_invoice_posts(monkeypatch)
    calls = _fake_claims(monkeypatch, client)
    client.create_scanner_invoice(
        new_wallets=CreateInvoiceNewWallets(chains=["niles"], key_method="mpc"),
        name="x",
        amount="1",
    )
    assert calls == [("niles", "mpc")]


def test_create_scanner_invoice_new_wallets_retries_key_already_assigned_with_fresh_claims(
    client, sent, monkeypatch
):
    from varnir import CreateInvoiceNewWallets

    _capture_invoice_posts(monkeypatch)
    calls = _fake_claims(monkeypatch, client)
    _refuse_assignments(monkeypatch, sent, ["Key already assigned"])

    invoice = client.create_scanner_invoice(
        new_wallets=CreateInvoiceNewWallets(chains=["sep", "niles"]),
        name="x",
        amount="1",
        currency="USDT",
    )

    # Every wallet is claimed again, not only the one that clashed.
    assert calls == [("sep", "standard"), ("niles", "standard")] * 2
    assert [tx["$tx"]["$o"] for tx in sent] == [
        {"wallet": {"$stream": "W-sep"}, "wallet2": {"$stream": "W-niles"}},
        {"wallet": {"$stream": "W-sep-2"}, "wallet2": {"$stream": "W-niles-2"}},
    ]
    assert [w.id for w in invoice.wallets] == ["W-sep-2", "W-niles-2"]


def test_create_scanner_invoice_new_wallets_gives_up_after_three_key_already_assigned(
    client, sent, monkeypatch
):
    from varnir import CreateInvoiceNewWallets

    captured = _capture_invoice_posts(monkeypatch)
    _fake_claims(monkeypatch, client)
    _refuse_assignments(monkeypatch, sent, ["Key already assigned"] * 3)

    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(
            new_wallets=CreateInvoiceNewWallets(chains=["sep", "niles"]),
            name="x",
            amount="1",
            currency="USDT",
        )
    assert "Key already assigned" in str(excinfo.value)
    assert len(sent) == 3
    assert captured == []


def test_create_scanner_invoice_new_wallets_does_not_retry_another_refusal(client, sent, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    captured = _capture_invoice_posts(monkeypatch)
    _fake_claims(monkeypatch, client)
    _refuse_assignments(monkeypatch, sent, ["Input Signature Incorrect"])

    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(
            new_wallets=CreateInvoiceNewWallets(chains=["sep", "niles"]),
            name="x",
            amount="1",
            currency="USDT",
        )
    assert "Input Signature Incorrect" in str(excinfo.value)
    assert len(sent) == 1
    assert captured == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        (
            {"chains": ["sep", "niles"]},
            "A native-coin invoice belongs to one network - give one chain, or use currency 'USDT'.",
        ),
        ({"chains": []}, "newWallets needs at least one chain."),
        ({"chains": "sep"}, "newWallets.chains must be a list of chains."),
    ],
)
def test_create_scanner_invoice_new_wallets_refuses_before_any_wallet_is_created(
    client, monkeypatch, kwargs, message
):
    from varnir import CreateInvoiceNewWallets

    captured = _capture_invoice_posts(monkeypatch)
    calls = _fake_claims(monkeypatch, client)
    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(
            new_wallets=CreateInvoiceNewWallets(**kwargs), name="x", amount="1"
        )
    assert excinfo.value.code == VarnirErrorCode.VALIDATION
    assert message in str(excinfo.value)
    assert calls == [] and captured == []


def test_create_scanner_invoice_refuses_wallets_and_new_wallets_together(client, monkeypatch):
    from varnir import CreateInvoiceNewWallets

    calls = _fake_claims(monkeypatch, client)
    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(
            wallet_ids=["W1"],
            new_wallets=CreateInvoiceNewWallets(chains=["niles"]),
            name="x",
            amount="1",
        )
    assert "Give either wallets or newWallets, not both." in str(excinfo.value)
    assert calls == []


def test_create_scanner_invoice_new_wallets_retries_while_the_wallet_index_lags(client, monkeypatch):
    """New wallets are not waited for in the wallet index, so the first POST
    can be refused with the ownership message; it is re-signed and resent."""
    import io
    import urllib.error

    from varnir import CreateInvoiceNewWallets
    from varnir.client import VarnirClient as _Client

    monkeypatch.setattr(_Client, "_new_wallet_invoice_retry_delay", 0)
    _fake_claims(monkeypatch, client)
    captured: List[Any] = []

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return b'{"id": "INV1", "url": "/pay/INV1"}'

    def _urlopen(request, timeout=None):
        captured.append(request)
        if len(captured) == 1:
            raise urllib.error.HTTPError(
                request.full_url, 400, "Bad Request", {},
                io.BytesIO(b'{"error": "Every wallet must belong to this identity."}'),
            )
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    invoice = client.create_scanner_invoice(
        new_wallets=CreateInvoiceNewWallets(chains=["niles"]), name="x", amount="1"
    )
    assert invoice.id == "INV1" and len(captured) == 2
    assert captured[0].data == captured[1].data


def test_create_scanner_invoice_with_existing_wallets_does_not_retry_an_ownership_refusal(client, monkeypatch):
    import io
    import urllib.error

    captured: List[Any] = []

    def _urlopen(request, timeout=None):
        captured.append(request)
        raise urllib.error.HTTPError(
            request.full_url, 400, "Bad Request", {},
            io.BytesIO(b'{"error": "Every wallet must belong to this identity."}'),
        )

    monkeypatch.setattr("urllib.request.urlopen", _urlopen)
    with pytest.raises(VarnirError):
        client.create_scanner_invoice(wallet_ids=["W1"], name="x", amount="1")
    assert len(captured) == 1


def test_create_wallet_claim_path_matches_typescript(client, sent, monkeypatch):
    """The claim carries ``?identity=`` so the gateway can apply the plan's wallet cap."""
    paths: List[str] = []

    def _get(_gateways, path, **_kw):
        paths.append(path)
        return {"id": "W1", "address": EXTERNAL_ADDRESS, "key_method": "standard"}

    monkeypatch.setattr("varnir._wallets.gateway_get", _get)
    client.create_wallet(CHAIN)
    assert paths[0] == _vector("createWallet")["path"].replace("{identity}", ID)


def test_create_wallet_plan_limit_stops_at_the_first_gateway(client, sent, monkeypatch):
    """A plan refusal is the account's, so no other gateway is asked."""
    message = "The Free plan allows 1 Standard wallet on NILES, and this account has 2."
    asked: List[str] = []

    def _get(gateways, _path, **_kw):
        asked.append(gateways[0])
        return {"code": "plan_limit", "limit": "standardWallets", "over": True, "error": message}

    monkeypatch.setattr("varnir._wallets.gateway_get", _get)
    with pytest.raises(VarnirError) as excinfo:
        client.create_wallet(CHAIN)
    assert excinfo.value.code == VarnirErrorCode.PLAN_LIMIT
    assert message in str(excinfo.value)
    assert len(asked) == 1
    assert not sent
