"""Cross-language conformance for social recovery with guardian identities (Varnir.Recovery, ``identity-v1``).

``tests/vectors/recovery-guardian.json`` is generated FROM ``@varnir/chain-client`` by
``tests/vectors/generate-recovery-guardian.ts`` (format: ``tests/vectors/README-recovery.md``). Every builder must
serialise to exactly the reference's bytes, and every client flow must post exactly the reference's bodies
(signatures included), read the same streams from the ledger nodes (never a gateway), and answer or refuse the same.
"""

from __future__ import annotations

import dataclasses
import json
import urllib.error
from pathlib import Path

import pytest

from activeledger import canonical_json

import varnir._recovery as recovery_module
from varnir import VarnirClient, VarnirError
from varnir.config import network_config
from varnir.social_recovery import (
    RECOVERY_BOND_HOLD_MS,
    RECOVERY_BOND_MAX_CREDITS,
    RECOVERY_BOND_MIN_CREDITS,
    RECOVERY_BOND_REFUND_PERCENT,
    RECOVERY_DOMAINS,
    RECOVERY_MAX_GUARDIANS,
    RECOVERY_MIN_GUARDIANS,
    RECOVERY_MIN_THRESHOLD,
    RECOVERY_REFUSALS,
    RECOVERY_SCHEME,
    RECOVERY_STATEMENT_TTL_MS,
    RECOVERY_STATEMENT_WINDOW_MS,
    RECOVERY_WAIT_MS,
    acknowledged_guardians,
    effective_recovery_config,
    is_recovery_configured,
    is_recovery_protected,
    recovery_acknowledge_input,
    recovery_approve_input,
    recovery_bond_input,
    recovery_bond_split,
    recovery_cancel_input,
    recovery_carry_keys_hash,
    recovery_disable_input,
    recovery_epoch_of,
    recovery_expire_input,
    recovery_finalize_input,
    recovery_refusal,
    recovery_release_bond_input,
    recovery_setup_input,
    recovery_sha256,
    recovery_start_input,
    recovery_tx_body,
    recovery_update_input,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "recovery-guardian.json").read_text())
CTX = VECTORS["context"]


def test_every_vector_group_is_present_with_its_exact_count():
    assert {k: len(v) for k, v in VECTORS.items() if isinstance(v, list)} == {
        "refusalTable": 40,
        "builds": 19,
        "buildErrors": 22,
        "configs": 24,
        "refusals": 67,
        "flows": 71,
    }


def test_constants_and_the_refusal_table():
    c = VECTORS["constants"]
    assert c == {
        "scheme": RECOVERY_SCHEME,
        "domains": RECOVERY_DOMAINS,
        "minGuardians": RECOVERY_MIN_GUARDIANS,
        "maxGuardians": RECOVERY_MAX_GUARDIANS,
        "minThreshold": RECOVERY_MIN_THRESHOLD,
        "statementWindowMs": RECOVERY_STATEMENT_WINDOW_MS,
        "statementTtlMs": RECOVERY_STATEMENT_TTL_MS,
        "bondHoldMs": RECOVERY_BOND_HOLD_MS,
        "waitMs": RECOVERY_WAIT_MS,
        "bondRefundPercent": RECOVERY_BOND_REFUND_PERCENT,
        "bondMinCredits": RECOVERY_BOND_MIN_CREDITS,
        "bondMaxCredits": RECOVERY_BOND_MAX_CREDITS,
    }
    assert [{"kind": k, "match": list(r["match"]), "reason": r["reason"]} for k, r in RECOVERY_REFUSALS.items()] == VECTORS[
        "refusalTable"
    ]


def test_helpers():
    h = VECTORS["helpers"]
    for c in h["sha256"]:
        assert recovery_sha256(c["input"]) == c["expected"]
    for c in h["carryKeysHash"]:
        assert recovery_carry_keys_hash(c["carryKeys"]) == c["expected"]
    for c in h["epochOf"]:
        assert recovery_epoch_of(c["record"], c["guardian"]) == c["expected"], c["name"]
    for c in h["bondSplit"]:
        assert recovery_bond_split(c["credits"]) == c["expected"]
    for c in h["recoveryIds"]:
        ids = VarnirClient.recovery_ids(c["publicKey"])
        assert {"recordId": ids.record_id, "newIdentity": ids.new_identity} == c["expected"]


def _build(builder, a):
    if builder == "setup":
        return recovery_setup_input(a["owner"], a["guardians"], a["threshold"])
    if builder == "update":
        if a.get("revert"):
            return recovery_update_input(a["owner"], revert=True)
        return recovery_update_input(a["owner"], a["guardians"], a["threshold"])
    if builder == "disable":
        return recovery_disable_input(a["owner"])
    if builder == "acknowledge":
        return recovery_acknowledge_input(a["guardian"], a["owner"], a["configVersion"], a["setupUmid"])
    if builder == "bond":
        return recovery_bond_input(a["payer"], a["newPublicKey"], a["target"], a["credits"], a["now"])
    if builder == "releaseBond":
        return recovery_release_bond_input(a["payer"])
    if builder == "start":
        return recovery_start_input(a["newPublicKey"], a["type"], a["target"], a["payer"], a["carryKeys"])
    if builder == "approve":
        return recovery_approve_input(
            guardian=a["guardian"],
            record=a["record"],
            new_public_key=a["newPublicKey"],
            target=a["target"],
            carry_keys=a["carryKeys"],
            epoch=a["epoch"],
            now=a["now"],
        )
    if builder == "cancel":
        return recovery_cancel_input(a["owner"], a["record"])
    if builder == "finalize":
        return recovery_finalize_input(a["record"], a["target"])
    if builder == "expire":
        return recovery_expire_input(a["record"], a["target"])
    if builder == "txBody":
        return recovery_tx_body(a["contract"], a["namespace"], a["entry"], a["i"], a["o"], a["expire"])
    raise AssertionError(builder)


@pytest.mark.parametrize("case", VECTORS["builds"], ids=lambda c: c["name"])
def test_builds_are_byte_identical(case):
    got = _build(case["builder"], case["args"])
    assert got == case["expected"]
    assert canonical_json(got) == case["json"]


@pytest.mark.parametrize("case", VECTORS["buildErrors"], ids=lambda c: c["name"])
def test_build_errors(case):
    with pytest.raises(VarnirError) as excinfo:
        _build(case["builder"], case["args"])
    assert excinfo.value.code.value == "VALIDATION"
    assert excinfo.value.message == case["message"]


@pytest.mark.parametrize("case", VECTORS["configs"], ids=lambda c: c["name"])
def test_configs(case):
    assert effective_recovery_config(json.loads(json.dumps(case["config"])), case["now"]) == case["effective"]
    assert is_recovery_configured(case["config"]) is case["configured"]
    assert acknowledged_guardians(case["config"]) == case["acknowledged"]
    assert is_recovery_protected(case["config"]) is case["protected"]


@pytest.mark.parametrize("case", VECTORS["refusals"], ids=lambda c: c["name"])
def test_refusals(case):
    got = recovery_refusal(case["message"])
    assert (None if got is None else {"kind": got["kind"], "reason": got["reason"]}) == case["expected"]
    if got is not None:
        assert got["message"] == case["message"]
        assert recovery_refusal(VarnirError(recovery_module.VarnirErrorCode.CONTRACT_REJECTED, case["message"]))["kind"] == got["kind"]


# ── flows: the client over faked ledger nodes ────────────────────────────────


def _config(case):
    nodes = case["options"].get("nodes") or CTX["nodes"]
    cfg = network_config(
        "testnet", ledger_nodes=nodes, gateways=CTX["gateways"], contracts={"recovery": CTX["contract"]}
    )
    if case["options"].get("noRecoveryContract"):
        cfg = dataclasses.replace(cfg, contracts={k: v for k, v in cfg.contracts.items() if k != "recovery"})
    return cfg


def _run(case, cfg):
    a = case["args"]
    if case["client"] == "static":
        s = VarnirClient.start_recovery(
            private_key=a["privateKey"], target=a["target"], payer=a["payer"], carry_keys=a.get("carryKeys"), config=cfg
        )
        return {"recordId": s.record_id, "newIdentity": s.new_identity, "umid": s.umid, "clientIdentity": s.client.identity}
    who = CTX["session"] if case["client"] == "session" else CTX[case["client"]]
    c = VarnirClient(
        identity=who["identity"],
        config=cfg,
        private_key=who["privateKey"],
        allow_single_node_recovery_reads=bool(case["options"].get("allowSingleNodeRecoveryReads")),
    )
    m = case["method"]
    if m == "setupRecovery":
        return c.setup_recovery(guardians=a["guardians"], threshold=a["threshold"])
    if m == "updateRecovery":
        if a.get("revert"):
            return c.update_recovery(revert=True)
        return c.update_recovery(guardians=a["guardians"], threshold=a["threshold"])
    if m == "disableRecovery":
        return c.disable_recovery()
    if m == "cancelRecovery":
        return c.cancel_recovery(a["recordId"])
    if m == "acknowledgeGuardian":
        e = a.get("expected")
        if e:
            return c.acknowledge_guardian(a["owner"], expected_version=e["version"], expected_setup_umid=e["setupUmid"])
        return c.acknowledge_guardian(a["owner"])
    if m == "getRecoveryBond":
        return c.get_recovery_bond()
    if m == "bondRecovery":
        return c.bond_recovery(new_public_key=a["newPublicKey"], target=a["target"], credits=a.get("credits"))
    if m == "releaseRecoveryBond":
        return c.release_recovery_bond()
    if m == "getRecoveryConfig":
        return c.get_recovery_config(a.get("identity"))
    if m == "approveRecovery":
        return c.approve_recovery(a["recordId"])
    if m == "finalizeRecovery":
        return c.finalize_recovery()
    if m == "expireRecovery":
        return c.expire_recovery()
    if m == "getRecovery":
        return c.get_recovery(a.get("recordId"))
    raise AssertionError(m)


@pytest.mark.parametrize("case", VECTORS["flows"], ids=lambda c: c["name"])
def test_flows(case, monkeypatch):
    posts, reads = [], []

    def fake(url, *, body=None, timeout=0):
        assert not url.startswith(CTX["gateways"][0]), f"recovery never uses the gateways: {url}"
        text = body.decode("utf-8") if isinstance(body, bytes) else body
        if url.endswith("/a/stream"):
            want = json.loads(text)["$streams"]
            for i in want:
                if i not in reads:
                    reads.append(i)
            served = case["perNode"].get(url[: -len("/a/stream")], case["docs"])
            if served == "down":
                raise urllib.error.HTTPError(url, 500, "down", {}, None)
            return json.dumps([d for d in served if d.get("_id") in want])
        posts.append({"node": url, "body": text})
        return json.dumps(CTX["txReply"])

    monkeypatch.setattr("varnir.transport._request", fake)
    monkeypatch.setattr(recovery_module, "_now_ms", lambda: CTX["now"])
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(VarnirError) as excinfo:
            _run(case, _config(case))
        assert excinfo.value.code.value == expected["error"]["code"], excinfo.value.message
        assert excinfo.value.retryable is expected["error"]["retryable"]
    else:
        assert _run(case, _config(case)) == expected["result"]
    assert reads == expected["reads"]
    assert posts == expected["posts"]


# ── not in the vectors: this port's own surface ──────────────────────────────


def test_start_recovery_returns_a_session_client_with_the_same_config_and_key(monkeypatch):
    case = next(c for c in VECTORS["flows"] if c["name"] == "start")
    monkeypatch.setattr("varnir.transport._request", lambda url, *, body=None, timeout=0: json.dumps(CTX["txReply"]))
    monkeypatch.setattr(recovery_module, "_now_ms", lambda: CTX["now"])
    cfg = _config(case)
    s = VarnirClient.start_recovery(
        private_key=CTX["newKey"]["privateKey"], target=CTX["owner"]["identity"], payer=CTX["payer"]["identity"], config=cfg
    )
    assert s.client.identity == CTX["recordId"] and s.client.private_key == CTX["newKey"]["privateKey"]
    assert s.client.config is cfg


def test_acknowledge_takes_both_expected_values_or_neither(monkeypatch):
    sent = []
    monkeypatch.setattr("varnir.transport._request", lambda url, *, body=None, timeout=0: sent.append(url))
    c = VarnirClient(
        identity=CTX["guardian"]["identity"], config=_config({"options": {}}), private_key=CTX["guardian"]["privateKey"]
    )
    with pytest.raises(VarnirError) as excinfo:
        c.acknowledge_guardian(CTX["owner"]["identity"], expected_version=1)
    assert excinfo.value.code.value == "VALIDATION"
    assert sent == []


def test_the_emailed_code_methods_are_gone():
    for name in ("submit_recovery_codes", "resend_recovery_code"):
        assert not hasattr(VarnirClient, name)


def test_guardian_withdraw_is_not_offered():
    """Decision 2026-12-07, 5: the contract keeps ``withdraw``, the SDK does not offer it."""
    import varnir
    import varnir.social_recovery as sr

    assert not hasattr(VarnirClient, "withdraw_recovery_approval")
    assert not hasattr(sr, "recovery_withdraw_input")
    for names in (sr.__all__, getattr(varnir, "__all__", [])):
        assert not [n for n in names if "withdraw" in n.lower() and ("recover" in n.lower() or "approval" in n.lower())]
