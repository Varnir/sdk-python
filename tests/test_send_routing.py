"""``send()`` routes by settlement mode: it settles on the ledger (no L1 gas)
when ``to`` is a Varnir identity, or an address of a Varnir wallet the ledger
can still credit; otherwise it takes (or, under ``settlement: 'l1'``, always
takes) the pre-existing L1 withdrawal path.

Ported from the TypeScript SDK's ``test/send-routing.test.ts`` (the
reference, at commit cc630a4) - the same 8 cases, against this SDK's own
transport seam (``varnir.client.gateway_get`` / ``varnir.client.send_to_any_node``,
monkeypatched the way ``test_client_writes.py`` and ``test_tx_references.py``
already do).

One deliberate deviation from the TS reference's own comment: the L1 path's
transaction is asserted with ``$entry == 'sign'``, not ``'presign'`` - that is
what the client (``send_tx``) actually sends; the contract's own ``vote()``
rewrites it to ``'presign'`` server-side. See ``varnir.transactions.send_tx``.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

import pytest

from varnir.client import VarnirClient
from varnir.errors import VarnirErrorCode
from varnir.transport import GatewayHttpError, LedgerRejection

ID = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256"
KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
RECIPIENT_IDENTITY = "f" * 64
CHAIN = "niles"

# Sentinel meaning "use the default 404" - lets a case explicitly ask for a
# lookup response of `None`/`{}` without it being confused for "not given".
_DEFAULT_404 = object()


def make_client() -> VarnirClient:
    return VarnirClient(identity=ID, network="testnet", private_key=KEY)


class Capture:
    """What one `capture(...)` install recorded."""

    def __init__(self) -> None:
        self.sent: List[Dict[str, Any]] = []
        self.lookup_calls = 0


@pytest.fixture
def capture(monkeypatch):
    """Factory: `capture(lookup=..., post_responder=...)` installs the stubs
    and returns a `Capture` to inspect afterwards - the same shape as the TS
    reference test's own `capture()` helper.

    * `lookup` - the by-address lookup's outcome: an exception instance to
      raise, a dict to return, or omitted for the common case (a 404, i.e.
      "not a Varnir address").
    * `post_responder(tx, call_index)` - given each submitted `$tx` (1-based
      call index), return `{"errors": [...]}` to simulate a ledger rejection
      on that call, or `None` for an ordinary commit.
    """

    def _install(
        lookup: Any = _DEFAULT_404,
        post_responder: Optional[Callable[[Dict[str, Any], int], Optional[Dict[str, Any]]]] = None,
    ) -> Capture:
        cap = Capture()

        def _get(_gateways, path, **_kw):
            if "/wallets/by-address/" in path:
                cap.lookup_calls += 1
                resolved = lookup
                if resolved is _DEFAULT_404:
                    resolved = GatewayHttpError(404, f"gateway {path} responded 404")
                if isinstance(resolved, BaseException):
                    raise resolved
                return resolved
            # Any other read (e.g. a proposal-stream check) - benign.
            return {}

        def _submit(_nodes, body, **_kw):
            tx = json.loads(body)["$tx"]
            cap.sent.append(tx)
            outcome = post_responder(tx, len(cap.sent)) if post_responder else None
            if outcome is not None:
                errors = outcome.get("errors")
                if errors:
                    raise LedgerRejection(errors[0], raw=outcome)
            return {"$umid": f"umid-{len(cap.sent)}"}

        monkeypatch.setattr("varnir.client.gateway_get", _get)
        monkeypatch.setattr("varnir.client.send_to_any_node", _submit)
        return cap

    return _install


# --- gateway_get must distinguish an HTTP 404 so send()'s routing can tell
# "not a Varnir address" from any other lookup failure. ---
def test_gateway_get_reports_an_http_404_as_a_gateway_http_error(monkeypatch):
    def _walk_raises_404(*_args, **_kwargs):
        raise GatewayHttpError(404, "gateway /wallets/by-address/TRX-NILE/0xdead responded 404")

    monkeypatch.setattr("varnir.transport._walk", _walk_raises_404)
    from varnir.transport import gateway_get

    with pytest.raises(GatewayHttpError) as excinfo:
        gateway_get(["http://g.invalid"], "/wallets/by-address/TRX-NILE/0xdead")
    assert excinfo.value.status == 404


# --- Case 1: `to` is a 64-hex identity - settles on the ledger, no lookup. ---
def test_case1_send_to_an_identity_settles_on_the_ledger(capture):
    cap = capture()
    result = make_client().send(chain=CHAIN, amount="1", to=RECIPIENT_IDENTITY)

    tx = cap.sent[0]
    assert tx["$entry"] == "transfer"
    assert tx["$o"]["to"]["$stream"] == RECIPIENT_IDENTITY
    assert "wallet" not in tx["$o"]["to"]
    assert cap.lookup_calls == 0
    assert result.settled_on == "ledger"


# --- Case 2: `to` is an address that resolves to a Varnir wallet. ---
def test_case2_a_resolved_address_settles_on_the_ledger(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup={"id": "W", "owner": "B"})
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS)

    tx = cap.sent[0]
    assert tx["$entry"] == "transfer"
    assert tx["$o"]["to"]["$stream"] == "B"
    assert tx["$o"]["to"]["wallet"] == "W"
    assert tx["$i"]["owner"]["toAddress"] == ADDRESS
    assert result.settled_on == "ledger"


# --- Case 3: the lookup 404s - falls back to the pre-existing L1 path. ---
def test_case3_a_404_lookup_takes_the_l1_path(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup=GatewayHttpError(404, "not found"))
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS)

    tx = cap.sent[0]
    assert tx["$entry"] == "sign"
    assert tx["$i"]["owner"]["to"] == ADDRESS
    assert result.settled_on == "l1"


# --- Case 4: the lookup resolves to an unassigned pool wallet (owner: null) - L1 path. ---
def test_case4_an_unassigned_pool_wallet_takes_the_l1_path(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup={"owner": None})
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS)

    tx = cap.sent[0]
    assert tx["$entry"] == "sign"
    assert result.settled_on == "l1"


# --- Case 5: settlement 'l1' skips the lookup entirely, even for a resolvable address. ---
def test_case5_settlement_l1_skips_the_lookup(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup={"id": "W", "owner": "B"})
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS, settlement="l1")

    tx = cap.sent[0]
    assert tx["$entry"] == "sign"
    assert cap.lookup_calls == 0
    assert result.settled_on == "l1"


# --- Case 6: settlement 'ledger' with a 404 lookup - refuses, sends nothing. ---
def test_case6_settlement_ledger_with_no_route_refuses(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup=GatewayHttpError(404, "not found"))

    from varnir.errors import VarnirError

    with pytest.raises(VarnirError) as excinfo:
        make_client().send(chain=CHAIN, amount="1", to=ADDRESS, settlement="ledger")

    assert excinfo.value.code is VarnirErrorCode.VALIDATION
    assert (
        str(excinfo.value.message)
        == f"{ADDRESS} is not a Varnir identity or wallet on {CHAIN}, and settlement 'ledger' does not allow L1"
    )
    assert cap.sent == []


# --- Case 7: the lookup itself fails (network error, not a 404). ---
def test_case7_auto_falls_back_to_l1_when_the_lookup_fails(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup=RuntimeError("gateway down (simulated)"))
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS)

    tx = cap.sent[0]
    assert tx["$entry"] == "sign"
    assert result.settled_on == "l1"


def test_case7_ledger_rethrows_a_lookup_outage(capture):
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"
    cap = capture(lookup=RuntimeError("gateway down (simulated)"))

    with pytest.raises(RuntimeError):
        make_client().send(chain=CHAIN, amount="1", to=ADDRESS, settlement="ledger")
    assert cap.sent == []


# --- Case 8: the address resolves, but the wallet's owner was recovered. ---
def test_case8_auto_falls_back_to_l1_after_a_recovered_identity_refusal(capture):
    NEW_IDENTITY = "c" * 64
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"

    def _post_responder(_tx, call_index):
        if call_index == 1:
            return {"errors": [f"Identity recovered - new identity is {NEW_IDENTITY}"]}
        return None

    cap = capture(lookup={"id": "W", "owner": "B"}, post_responder=_post_responder)
    result = make_client().send(chain=CHAIN, amount="1", to=ADDRESS)

    assert len(cap.sent) == 2
    assert cap.sent[0]["$entry"] == "transfer"
    assert cap.sent[1]["$entry"] == "sign"
    assert result.settled_on == "l1"


def test_case8_ledger_rethrows_the_recovered_identity_refusal(capture):
    NEW_IDENTITY = "c" * 64
    ADDRESS = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH"

    def _post_responder(_tx, _call_index):
        return {"errors": [f"Identity recovered - new identity is {NEW_IDENTITY}"]}

    cap = capture(lookup={"id": "W", "owner": "B"}, post_responder=_post_responder)

    from varnir.errors import VarnirError

    with pytest.raises(VarnirError) as excinfo:
        make_client().send(chain=CHAIN, amount="1", to=ADDRESS, settlement="ledger")

    assert "Identity recovered" in str(excinfo.value.message)
    assert len(cap.sent) == 1
