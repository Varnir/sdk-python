"""Keys, treasury, wallets, commerce and the exchange.

Every guard here is a convenience rather than the enforcement - the contracts
re-check all of it. What these protect is the quality of the failure, and in two
cases something worse: a transaction that RESOLVES while changing nothing, which
hands back a real umid and leaves the caller believing it worked.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from varnir import VarnirErrorCode
from varnir._keys import AddKeyOptions, AssetRule, KeyRole, SpendPolicy, role_of
from varnir._orders import OrderLeg, SignedOrder, SwapLeg
from varnir._wallets import normalise_token_address
from varnir.client import LedgerKey, VarnirClient
from varnir.errors import VarnirError
from varnir.signing import public_key_for_private_key, verify_payload

KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
OWNER_KEY = "0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc"
OTHER_KEY = "0x03deadbeef"

COMMIT: Dict[str, Any] = {"$umid": "u1", "$summary": {"vote": 3, "commit": 1}, "$streams": {"new": []}}


def _meta(authorities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The identity's META document (`/console/stream/<id>:stream`) - a
    SEPARATE gateway read from the plain stream below. Authorities live here."""
    return {"authorities": authorities}


def _stream(restrictions: Dict[str, Any] | None = None, **extra: Any) -> Dict[str, Any]:
    """The identity's plain stream document - restrictions (scopes/policy)
    live here, joined onto the meta doc's authorities by key hash."""
    return {"restrictions": restrictions or {}, **extra}


OWNER_AND_PERMANENT_AGENT_META = _meta(
    [
        {"public": OWNER_KEY, "type": "secp256k1", "stake": 100, "hash": "h1"},
        {"public": OTHER_KEY, "type": "secp256k1", "stake": 1, "hash": "h2"},
    ]
)


@pytest.fixture
def client(monkeypatch):
    """A writable client whose ledger reads and submissions are scripted."""
    state: Dict[str, Any] = {
        "meta": OWNER_AND_PERMANENT_AGENT_META,
        "stream": _stream(),
        "response": COMMIT,
    }

    def _submit(_nodes, _body, **_kw):
        return state["response"]

    def _get(_gateways, path, **_kw):
        for fragment, doc in state.get("routes", {}).items():
            if fragment in path:
                return doc
        if path.endswith(("%3Astream", ":stream")):
            return state["meta"]
        return state["stream"]

    monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
    monkeypatch.setattr("varnir.client.gateway_get", _get)
    for module in ("varnir._wallets", "varnir._commerce", "varnir._orders"):
        monkeypatch.setattr(f"{module}.gateway_get", _get)

    c = VarnirClient(identity="id0", private_key=KEY)
    c._state = state  # type: ignore[attr-defined]
    return c


# -- key expiry ---------------------------------------------------------------


def test_an_expiry_in_the_past_is_refused(client):
    with pytest.raises(VarnirError) as excinfo:
        client.add_key(AddKeyOptions(public_key=OTHER_KEY, expire="2020-01-01T00:00:00Z"))
    assert "past" in str(excinfo.value)


def test_the_owner_key_cannot_be_given_an_expiry(monkeypatch, client):
    """Re-keying is owner-signed: a lapsed owner can never re-key the identity."""
    from varnir.keys import compute_identity

    client.identity = compute_identity(OWNER_KEY)
    with pytest.raises(VarnirError) as excinfo:
        client.add_key(AddKeyOptions(public_key=OWNER_KEY, expire="2030-01-01T00:00:00Z"))
    assert "owner key" in str(excinfo.value)


@pytest.mark.parametrize("role", ["proposer", "dual", "verifier", "readonly", "offledger"])
def test_the_owner_key_cannot_be_added_again(monkeypatch, client, role):
    """Adding an attached key replaces it: the identity would have no owner."""
    from varnir.keys import compute_identity
    from varnir.signing import public_key_for_private_key

    sent = []
    monkeypatch.setattr("varnir.client.send_to_any_node", lambda *a, **k: sent.append(a))
    signer = public_key_for_private_key(KEY)
    # The key the identity was computed from is the owner's, and so is the
    # key that signs the change.
    for identity, key in (
        (compute_identity(OWNER_KEY), OWNER_KEY),
        ("id0", signer),
        ("id0", signer[2:].upper()),
    ):
        client.identity = identity
        for call in (
            lambda: client.add_key(AddKeyOptions(public_key=key, role=role)),
            lambda: client.add_key(public_key=key),
        ):
            with pytest.raises(VarnirError) as excinfo:
                call()
            assert excinfo.value.code is VarnirErrorCode.VALIDATION
            assert "own stake-100 owner key" in str(excinfo.value)
    assert sent == []


def test_expiring_the_last_permanent_key_is_refused(client):
    """THE lockout invariant.

    At least one authority must carry no ``expire`` field at all - a far-future
    date does not count, because it still lapses. Re-adding a key REPLACES it
    (Activeledger dedupes by key hash), so it cannot be its own survivor.
    """
    client._state["meta"] = _meta(
        [
            {"public": OTHER_KEY, "stake": 1, "hash": "h1", "expire": "2030-01-01T00:00:00Z"},
            {"public": "0x04cafe", "stake": 1, "hash": "h2"},
        ]
    )
    with pytest.raises(VarnirError) as excinfo:
        client.add_key(AddKeyOptions(public_key="0x04cafe", expire="2031-01-01T00:00:00Z"))
    assert "lock the identity out" in str(excinfo.value)


def test_a_gateway_that_cannot_answer_defers_rather_than_refusing(monkeypatch, client):
    """A failed read is not evidence of a lockout; the contract checks too."""

    def _explode(*_a, **_kw):
        raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, "gateway down")

    monkeypatch.setattr("varnir.client.gateway_get", _explode)
    result = client.add_key(AddKeyOptions(public_key=OTHER_KEY, expire="2030-01-01T00:00:00Z"))
    assert result["$umid"] == "u1"


# -- policy and roles ---------------------------------------------------------


def test_a_period_cap_without_a_window_is_refused(client):
    """Stored verbatim on-ledger, and then it never limits anything."""
    policy = SpendPolicy({"TRX-NILE:#native": AssetRule(period_cap="1000000")})
    with pytest.raises(VarnirError) as excinfo:
        client.add_key(AddKeyOptions(public_key=OTHER_KEY, policy=policy))
    assert "window_ms" in str(excinfo.value)


@pytest.mark.parametrize("role", [KeyRole.PROPOSER, KeyRole.READONLY, KeyRole.OFFLEDGER])
def test_a_threshold_on_a_key_that_cannot_confirm_is_refused(client, role):
    """Accepting it would look like arming a control that was never armed."""
    with pytest.raises(VarnirError):
        client.add_key(
            AddKeyOptions(public_key=OTHER_KEY, role=role, approval_threshold="0")
        )


def test_a_zero_threshold_is_written_as_a_STRING(client):
    """Varnir.Keys gates on truthiness, so a numeric 0 leaves it ungated."""
    captured: Dict[str, Any] = {}

    original = client._submit_key_change
    client._submit_key_change = lambda role_input: captured.update(role_input) or COMMIT

    client.add_key(AddKeyOptions(public_key=OTHER_KEY, role=KeyRole.DUAL))
    assert captured["treasury"] == "0"
    assert isinstance(captured["treasury"], str)
    client._submit_key_change = original


def test_the_owner_key_cannot_be_removed(client):
    """The contract refuses by DOING NOTHING - the transaction still resolves."""
    from varnir.keys import compute_identity

    client.identity = compute_identity(OWNER_KEY)
    with pytest.raises(VarnirError) as excinfo:
        client.remove_key(OWNER_KEY)
    assert "owns it" in str(excinfo.value)


def test_a_role_comes_from_its_label_with_stake_as_the_fail_safe():
    def key(stake: int, label=None) -> LedgerKey:
        return LedgerKey("0x02", "secp256k1", stake, label, None, None, [], None)

    assert role_of(key(100)) == KeyRole.OWNER
    # Exactly 100, never >=: the read role is written at stake 9000.
    assert role_of(key(9000)) == KeyRole.READONLY
    assert role_of(key(80)) == KeyRole.DUAL
    assert role_of(key(1)) == KeyRole.PROPOSER
    assert role_of(key(1, "offledger")) == KeyRole.OFFLEDGER
    assert role_of(key(80, "verifier")) == KeyRole.VERIFIER


# -- treasury -----------------------------------------------------------------


def test_a_read_only_key_cannot_confirm_despite_clearing_the_stake_gate(client):
    """Stake 9000 passes a >= 80 check; the contract refuses BY ROLE."""
    client._state["meta"] = _meta(
        [{"public": public_key_for_private_key(KEY), "stake": 9000, "label": "read", "hash": "h1"}]
    )
    client._state["routes"] = {
        "prop1": {
            "requiresTreasury": True,
            "proposedBy": "someoneelse",
            "expiresAt": "2099-01-01T00:00:00Z",
            "request": {},
        }
    }
    with pytest.raises(VarnirError) as excinfo:
        client.confirm_transfer("prop1")
    assert excinfo.value.code is VarnirErrorCode.NOT_OWNER
    assert "readonly" in str(excinfo.value)


def test_an_already_confirmed_proposal_cannot_be_voided(client):
    client._state["routes"] = {
        "prop1": {"requiresTreasury": True, "approved": "umid-confirmed", "request": {}}
    }
    with pytest.raises(VarnirError) as excinfo:
        client.void_transfer("prop1")
    assert excinfo.value.code is VarnirErrorCode.ALREADY_SETTLED


def test_a_confirmed_proposal_is_read_from_the_field_the_contract_writes(client):
    """REGRESSION, and this port is the one that was right.

    The contract's terminal marker is ``approved`` - the umid of the confirming
    transaction - and ``approvedBy`` does not exist on the document at all.
    Reading the wrong name returns None forever, so ``is_settled`` never sees a
    confirmed proposal and ``list_pending_approvals`` reports it as outstanding
    work indefinitely. The .NET and JVM ports both had it wrong; porting to a
    third language is what surfaced it.

    Pinned here so a later tidy-up cannot "correct" the short name into the
    property name and quietly break what already works.
    """
    client._state["routes"] = {
        "prop1": {
            "requiresTreasury": True,
            "approved": "umid-confirmed",
            "request": {},
        }
    }
    proposal = client.get_transfer_proposal("prop1")
    assert proposal is not None
    assert proposal.approved_by == "umid-confirmed"
    assert proposal.is_settled is True


def test_an_undated_pending_proposal_reports_itself_expired(client):
    """Fails CLOSED: confirming skips the spending-policy check."""
    client._state["stream"] = {"pendingTreasury": {"p1": {"umid": "u1"}}}
    client._state["routes"] = {"p1": {"requiresTreasury": True, "request": {}}}

    pending = client.list_pending_approvals()
    assert len(pending) == 1
    assert pending[0].is_expired is True


def test_a_settled_proposal_is_not_reported_as_pending(client):
    """The summary lists what was raised; the proposal stream is the truth."""
    client._state["stream"] = {"pendingTreasury": {"done": {"umid": "u2"}}}
    client._state["routes"] = {
        "done": {"requiresTreasury": True, "approved": "umid-confirmed", "request": {}}
    }
    assert client.list_pending_approvals() == []


# -- wallets ------------------------------------------------------------------


def test_a_pool_claim_tries_every_gateway_not_just_the_first(monkeypatch, client):
    """Each gateway serves its own watchlist, and an empty one answers 200."""
    seen: List[str] = []

    def _get(gateways, path, **_kw):
        seen.append(gateways[0])
        if "pregen-pool" not in path:
            return client._state["stream"]
        if gateways[0].endswith("gate1-testnet.varnir.site"):
            return {"error": "no wallets left"}
        return {"id": "wallet1", "address": "T9yD", "key_method": "standard"}

    monkeypatch.setattr("varnir._wallets.gateway_get", _get)
    wallet = client.create_wallet("niles")

    assert wallet.id == "wallet1"
    assert wallet.chain == "niles"
    assert wallet.symbol == "TRX"
    # gate1 answered "none left" with a 200, so ordinary failover never fires.
    assert any("gate1" in g for g in seen) and any("gate2" in g for g in seen)


def test_a_token_address_normalises_the_way_the_registry_keys_it():
    """If this disagreed with minigate, deposits would miss their registry entry."""
    assert normalise_token_address("0xABCDEF") == "abcdef"
    assert normalise_token_address("  0xabcdef  ") == "abcdef"
    assert normalise_token_address("41" + "A" * 40) == "a" * 40
    # The 41 prefix goes only at the full Tron length.
    assert normalise_token_address("41abc") == "41abc"


# -- commerce -----------------------------------------------------------------


def test_an_invoice_needs_at_least_one_wallet(client):
    with pytest.raises(VarnirError) as excinfo:
        client.create_scanner_invoice(wallet_ids=[], name="x", amount="1")
    assert excinfo.value.code is VarnirErrorCode.VALIDATION


def test_a_request_body_omits_absent_fields_rather_than_nulling_them(client):
    """`null` and omitted are different bytes, and the body is signed."""
    from varnir._api import json_body

    body = json_body(owner="id0", name="a", description=None, reference=None)
    assert json.loads(body) == {"owner": "id0", "name": "a"}
    assert "null" not in body
    # No spaces, matching JSON.stringify.
    assert body == '{"owner":"id0","name":"a"}'


# -- orders -------------------------------------------------------------------


def _order(client, give="10", want="5", salt="0xabcd") -> SignedOrder:
    return client.create_order(
        give=OrderLeg("niles", give), want=OrderLeg("sep", want),
        expire_ms=1800000000000, salt=salt,
    )


def test_an_order_signs_its_own_canonical_bytes_in_a_fixed_field_order(client):
    order = _order(client)
    # The contract re-serialises this exact object to verify the signature and
    # recompute the hash. Reordering is a rejected trade.
    assert list(order.order.keys()) == ["maker", "give", "want", "expire", "salt", "domain"]
    assert verify_payload(order.canonical(), order.sig, public_key_for_private_key(KEY))


def test_the_same_salt_reproduces_the_same_order_and_hash(client):
    """A retry rebuilds identical bytes, so it is the same order."""
    a, b = _order(client, salt="0xfeed"), _order(client, salt="0xfeed")
    assert a.canonical() == b.canonical()
    assert a.order_hash == b.order_hash and a.sig == b.sig
    assert _order(client, salt="0xbeef").order_hash != a.order_hash


def test_the_order_hash_is_sha256_of_the_canonical_bytes(client):
    import hashlib

    order = _order(client)
    assert order.order_hash == hashlib.sha256(order.canonical().encode()).hexdigest()


def test_a_maker_cannot_fill_its_own_order(client):
    with pytest.raises(VarnirError) as excinfo:
        client.fill_order(_order(client))
    assert "your own order" in str(excinfo.value)


def test_a_partial_fill_that_would_leave_dust_is_refused(client):
    """give 10 / want 3: a fill of 1 pays out 10/3 of a smallest unit."""
    order = _order(client, give="0.00001", want="0.000000000000000003")
    client.identity = "someone-else"  # so the self-trade guard does not fire first
    with pytest.raises(VarnirError) as excinfo:
        client.fill_order(order, fill_amount="1")
    assert "dust" in str(excinfo.value)


def test_an_omitted_min_receive_leaves_the_taker_input_unchanged(client):
    """Appended only when supplied, so the signed bytes match the old build."""
    order = _order(client, give="0.00001", want="0.000000000000000004")
    client.identity = "someone-else"

    captured: Dict[str, Any] = {}
    client._submit = lambda tx, **kw: captured.update(tx) or COMMIT

    client.fill_order(order, fill_amount="2")
    assert "minReceive" not in captured["$i"]["taker"]

    client.fill_order(order, fill_amount="2", min_receive="5")
    assert captured["$i"]["taker"]["minReceive"] == "5"


def test_two_orders_from_the_same_identity_cannot_be_matched(client):
    order = _order(client)
    with pytest.raises(VarnirError) as excinfo:
        client.match_orders(order, order)
    assert "self-trade" in str(excinfo.value)


# -- swaps --------------------------------------------------------------------


def test_both_parties_sign_the_same_swap_bytes(client):
    """If the two signed different bytes the ledger would reject one."""
    swap = client.build_swap(
        maker=SwapLeg("maker1", "niles", "1.5"), taker=SwapLeg("taker1", "sep", "0.001")
    )
    before = swap.canonical()

    client.identity = "maker1"
    client.sign_swap(swap)
    client.identity = "taker1"
    client.sign_swap(swap)

    assert swap.canonical() == before
    assert len(swap.sigs) == 2
    public = public_key_for_private_key(KEY)
    assert verify_payload(before, swap.sigs["maker1"], public)
    assert verify_payload(before, swap.sigs["taker1"], public)


def test_a_half_signed_swap_is_sent_as_the_reference_sends_it(client, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "varnir.transport.send_to_any_node",
        lambda nodes, body, **kw: sent.append(body) or {"$umid": "u"},
    )
    swap = client.build_swap(
        maker=SwapLeg("maker1", "niles", "1.5"), taker=SwapLeg("taker1", "sep", "0.001")
    )
    client.identity = "maker1"
    client.sign_swap(swap)

    assert client.submit_swap(swap) == {"$umid": "u"}
    assert len(sent) == 1 and '"maker1"' in sent[0] and '"taker1"' not in sent[0].split('"$sigs"')[1]


def test_a_swap_between_one_identity_and_itself_is_refused(client):
    with pytest.raises(VarnirError) as excinfo:
        client.build_swap(
            maker=SwapLeg("same", "niles", "1"), taker=SwapLeg("same", "sep", "1")
        )
    assert "two different identities" in str(excinfo.value)
