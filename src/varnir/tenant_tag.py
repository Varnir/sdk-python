"""Tenant-tagged transfers and the pure functions they need.

Ported from the TypeScript SDK's ``src/tenant-tag.ts``; the spec is
the tenant-tag and node-reads port spec sections 3 and 4.

The shard and fee functions mirror the ``tenant-fee`` block every fee-taking
contract carries. The ledger recomputes every one of them, so they exist to
build the exact transaction it expects and to refuse early with a clear reason.

:func:`build_membership_transfer` builds a member's tagged transfer in
``membership`` signing: the shard goes in ``$o.tenant`` unsigned, so no
tenant-gateway signature is needed. A ``live`` tenant signs every transfer with
a tenant key only its gateway holds; that is refused here
(``TENANT_NEEDS_GATEWAY``).

**Key order is the contract**, exactly as in ``transactions.py``: the dicts
below are written in the order the signed bytes need.
"""

from __future__ import annotations

import copy
import hashlib
import re
import time
from typing import Any, Dict, List, Optional

from .config import contract_ref
from .errors import VarnirError, VarnirErrorCode

__all__ = [
    "RESERVED_BASE",
    "PRIORITY_SHARDS_MAX",
    "COPY_EPOCH",
    "COPY_LEASE_MARGIN_MS",
    "shard_index",
    "shard_stream_id",
    "shard_index_for",
    "all_shard_indexes",
    "shards_synced",
    "quote_fee",
    "adjusted_base",
    "quote_split",
    "DEPOSIT_FEE_BPS_MAX",
    "DEPOSIT_FEE_CEILING_DEFAULT",
    "quote_deposit_fee",
    "deposit_fee_charged",
    "parse_deposit_fee_rule",
    "signing_mode",
    "tenant_member_hash",
    "membership_problem",
    "build_membership_transfer",
    "quote_member_fee",
    "build_member_withdrawal",
]

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGITS = re.compile(r"[0-9]{1,40}")
_BIGINT_TEXT = re.compile(r"\s*-?[0-9]+\s*|\s*")
_MAX_SAFE = 2**53 - 1

#: Reserved (priority) shards start here, past every hashed range.
RESERVED_BASE = 256
#: The most reserved shards a tenant may have.
PRIORITY_SHARDS_MAX = 8
#: The shard-copy epoch Varnir.Tenants writes and trusts.
COPY_EPOCH = 1
#: How long before a copy's lease ends a builder goes back to the master read.
COPY_LEASE_MARGIN_MS = 15 * 60_000


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_int(value: Any) -> bool:
    """JavaScript's ``Number.isInteger`` on a parsed JSON value."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and value.is_integer())


def _is_safe_int(value: Any) -> bool:
    return _is_int(value) and abs(value) <= _MAX_SAFE


def _truthy(value: Any) -> bool:
    """JavaScript truthiness of a parsed JSON value (an empty list or object is truthy)."""
    return not (value is None or value is False or value == 0 or value == "")


def _big(value: Any) -> int:
    """JavaScript ``BigInt(value)`` for the values a fee config can hold."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and _BIGINT_TEXT.fullmatch(value):
        return int(value) if value.strip() else 0
    raise ValueError(f"cannot convert {value!r} to a whole number")


def _tdiv(a: int, b: int) -> int:
    """Integer division truncating toward zero, as BigInt ``/`` does."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def _get(obj: Any, key: str) -> Any:
    return obj.get(key) if isinstance(obj, dict) else None


def shard_index(sender_stream_id: str, shards: int) -> int:
    """Which shard a sender uses: the first 8 hex chars of
    ``sha256(sender stream id)``, mod the shard count."""
    if not _is_int(shards) or shards < 1:
        raise ValueError("shards must be a positive whole number")
    return int(_sha256_hex(sender_stream_id)[:8], 16) % int(shards)


def shard_stream_id(tenant_id: str, index: int) -> str:
    """The id of a tenant's shard stream: ``sha256(tenantId + "tenant.shard." + index)``."""
    return _sha256_hex(f"{tenant_id}tenant.shard.{index}")


def shard_index_for(sender_stream_id: str, fee_config: Any) -> int:
    """Which shard a sender uses under ``fee_config``: its reserved shard when
    ``priority`` names it, otherwise :func:`shard_index`."""
    priority = _get(fee_config, "priority")
    if isinstance(priority, dict) and sender_stream_id in priority:
        i = priority[sender_stream_id]
        if not _is_int(i) or i < RESERVED_BASE or i >= RESERVED_BASE + PRIORITY_SHARDS_MAX:
            raise ValueError("the tenant's priority shard map is malformed")
        return int(i)
    return shard_index(sender_stream_id, _get(fee_config, "shards"))


def all_shard_indexes(master: Any) -> List[int]:
    """Every shard index a tenant ever created, hashed then reserved."""
    n = _get(master, "shardsCreated")
    r = _get(master, "reservedCreated")
    n = int(n) if _is_int(n) and n > 0 else 0
    r = int(r) if _is_int(r) and r > 0 else 0
    return list(range(n)) + [RESERVED_BASE + k for k in range(r)]


def shards_synced(master: Any, now: Optional[int] = None) -> bool:
    """Whether the master records that EVERY shard holds its current copy of the
    fee config, so a transfer can leave out ``$r.tenant``."""
    now = _now_ms() if now is None else now
    if not isinstance(master, dict):
        return False
    seq = master.get("copySeq")
    synced = master.get("copySynced")
    if not _is_safe_int(seq) or seq < 1 or not isinstance(synced, list):
        return False
    epoch = master.get("copyEpoch")
    if not _is_int(epoch) or epoch != COPY_EPOCH:
        return False
    valid_until = master.get("copyValidUntil")
    if not _is_safe_int(valid_until) or valid_until <= now + COPY_LEASE_MARGIN_MS:
        return False
    indexes = all_shard_indexes(master)
    return len(indexes) > 0 and all(any(_is_int(x) and x == i for x in synced) for i in indexes)


def quote_fee(fee_config: Any, op: str, amount: str) -> str:
    """The fee for ``amount`` under ``op``: bps of the amount rounded down, plus
    the flat part."""
    if not isinstance(amount, str) or not _DIGITS.fullmatch(amount):
        raise ValueError("amount must be a whole-number string")
    rates = _get(fee_config, "rates")
    rate = _get(rates, op)
    if not _truthy(rate):
        return "0"
    bps = _big(_get(rate, "bps"))
    flat = _big(_get(rate, "flat"))
    return str(_tdiv(int(amount) * bps, 10000) + flat)


# ---- tenant deposit fee (the tenant deposit-fee decision; plan §3, §4, §7) ----

#: The hard maximum of a deposit fee's percentage part, 3% (DEPOSIT_FEE_BPS_MAX in Varnir.Tenants).
DEPOSIT_FEE_BPS_MAX = 300
#: Varnir's ceiling on a tenant it has set none for: 1%, no asset caps.
DEPOSIT_FEE_CEILING_DEFAULT: Dict[str, Any] = {"bps": 100, "assets": {}}
_ROW_DIGITS = re.compile(r"[0-9]{1,30}")
_HEX_TOKEN = re.compile(r"(0x)?[0-9A-Fa-f]+")


def _deposit_fee_key(asset_key: str) -> str:
    """The key a rule row is looked up under (Varnir.Deposit tdAssetKey):
    "<network>:<token>", a hex token in lower case, no token "#native"."""
    network, sep, token = asset_key.partition(":")
    if not sep:
        return asset_key
    token = token or "#native"
    return network + ":" + (token.lower() if _HEX_TOKEN.fullmatch(token) else token)


def _deposit_fee_row(assets: Any, key: str) -> Optional[tuple]:
    """A rule's row for ``key`` as ``(min, activation)``, or None for none or a
    malformed one (Varnir.Deposit tdRow)."""
    row = _get(assets, key)
    if not isinstance(row, dict):
        return None
    mn, act = row.get("min"), row.get("activation")
    if not (isinstance(mn, str) and _ROW_DIGITS.fullmatch(mn) and isinstance(act, str) and _ROW_DIGITS.fullmatch(act)):
        return None
    return int(mn), int(act)


def _deposit_fee_on(bps: int, row: Optional[tuple], a: int, first: bool) -> int:
    """The fee on ``a`` under bps and a row (Varnir.Deposit tdFee)."""
    if row is None or a <= 0:
        return 0
    fee = max(a * bps // 10000, row[0]) + (row[1] if first else 0)
    return min(fee, a * 5000 // 10000)


def _whole_bps(v: Any) -> bool:
    return _is_int(v) and v >= 0


def quote_deposit_fee(rule: Any, asset_key: str, amount: str, first: bool) -> str:
    """The tenant deposit fee on one credited amount under one rule (a fee
    config's ``depositFee`` or a wallet's ``depositFeeRule``), in the asset's
    smallest unit: max(floor(amount x min(bps, 300) / 10000), min) +
    (activation when ``first``), never more than half the amount. A hex token
    in ``asset_key`` ("<network>:<token>") is looked up in lower case. No rule,
    a bps that is not a whole number >= 0, no row (or a malformed row) for the
    asset, or a zero amount: "0". Mirrors Varnir.Deposit tdFee; for what a
    deposit to a wallet is actually charged, use :func:`deposit_fee_charged`."""
    if not isinstance(amount, str) or not _DIGITS.fullmatch(amount):
        raise ValueError("amount must be a whole-number string")
    if not isinstance(rule, dict) or not _whole_bps(rule.get("bps")):
        return "0"
    row = _deposit_fee_row(rule.get("assets"), _deposit_fee_key(asset_key))
    return str(_deposit_fee_on(min(int(rule["bps"]), DEPOSIT_FEE_BPS_MAX), row, int(amount), first))


def deposit_fee_charged(wallet_state: Any, current: Any, ceiling: Any, asset_key: str, amount: str) -> str:
    """What the ledger charges on one deposit of ``amount`` in ``asset_key`` to a
    tenant deposit wallet, from the wallet's stream state (``tenant``,
    ``depositFeeRule``, ``depositFeeActivated``), the tenant's current rule
    (``feeConfig.depositFee``) and Varnir's ceiling (the master's
    ``depositFeeCeiling``; not a dict is the 1% default, no asset caps). Mirrors
    Varnir.Deposit tdRuleOf, tdAssetKey, tdRow, tdFee and tdTake: the snapshot
    counts only on a wallet whose ``tenant`` is the snapshot's ``tenantId``; the
    activation only when the snapshot row has one and the wallet has no
    ``depositFeeActivated``; the fee is the lower of the snapshot's and the
    current rule's clamped to the ceiling (a malformed current row is no row).
    A second deposit to a new wallet in the same ledger transaction pays no
    activation: pass the wallet with ``depositFeeActivated`` set for it."""
    if not isinstance(amount, str) or not _DIGITS.fullmatch(amount):
        raise ValueError("amount must be a whole-number string")
    a = int(amount)
    w = wallet_state
    if not isinstance(w, dict) or not isinstance(w.get("tenant"), str) or not _HEX64.fullmatch(w["tenant"]):
        return "0"
    r = w.get("depositFeeRule")
    if not isinstance(r, dict) or r.get("tenantId") != w["tenant"]:
        return "0"
    bps = r.get("bps")
    if not _is_int(bps) or bps < 0 or bps > DEPOSIT_FEE_BPS_MAX or not isinstance(r.get("assets"), dict):
        return "0"
    key = _deposit_fee_key(asset_key)
    snap_row = _deposit_fee_row(r["assets"], key)
    if snap_row is None or a <= 0:
        return "0"
    first = snap_row[1] > 0 and not _truthy(w.get("depositFeeActivated"))
    c = ceiling if isinstance(ceiling, dict) else DEPOSIT_FEE_CEILING_DEFAULT
    cur_fee = 0
    if isinstance(current, dict) and _whole_bps(current.get("bps")) and _whole_bps(c.get("bps")):
        cur_row = _deposit_fee_row(current.get("assets"), key)
        cap_row = _deposit_fee_row(c.get("assets"), key) or (0, 0)
        if cur_row is not None:
            clamped = (min(cur_row[0], cap_row[0]), min(cur_row[1], cap_row[1]))
            cur_fee = _deposit_fee_on(min(int(current["bps"]), int(c["bps"]), DEPOSIT_FEE_BPS_MAX), clamped, a, first)
    return str(min(_deposit_fee_on(int(bps), snap_row, a, first), cur_fee))


def parse_deposit_fee_rule(wallet_state: Any) -> Optional[Dict[str, Any]]:
    """The ``depositFeeRule`` snapshot a tenant deposit wallet carries, as
    ``{tenantId, version, bps, assets}``, or None when absent, not for the
    wallet's tenant (the wallet's ``tenant`` not a tenant id or not the rule's
    ``tenantId``: the ledger charges nothing then) or malformed (version not a
    whole number >= 0, bps not a whole number 0..300, assets not an object, a
    row's min or activation not a whole-number string)."""
    r = _get(wallet_state, "depositFeeRule")
    if not isinstance(r, dict):
        return None
    tenant = wallet_state.get("tenant")
    if not isinstance(tenant, str) or not _HEX64.fullmatch(tenant) or r.get("tenantId") != tenant:
        return None
    if not _is_safe_int(r.get("version")) or r["version"] < 0:
        return None
    bps = r.get("bps")
    if not _is_int(bps) or bps < 0 or bps > DEPOSIT_FEE_BPS_MAX:
        return None
    raw = r.get("assets")
    if not isinstance(raw, dict):
        return None
    assets = {}
    for key, row in raw.items():
        if not isinstance(row, dict):
            return None
        mn, act = row.get("min"), row.get("activation")
        if not (isinstance(mn, str) and _ROW_DIGITS.fullmatch(mn) and isinstance(act, str) and _ROW_DIGITS.fullmatch(act)):
            return None
        assets[key] = {"min": mn, "activation": act}
    return {"tenantId": r["tenantId"], "version": int(r["version"]), "bps": int(bps), "assets": assets}


def adjusted_base(rates: Any, op: str, adjust: Any) -> Dict[str, Any]:
    """A parent's rates for ``op`` adjusted for one partner: bps and flat each
    scaled by ``(10000 + adjust) / 10000``, rounded down, the factor never below
    0 and bps never above 10000."""
    if not _is_int(adjust) or adjust < -10000 or adjust > 10000:
        raise ValueError("the partner's baseAdjustBps is malformed")
    rate = _get(rates, op)
    if not _truthy(rate):
        return {"rates": {}}
    factor = max(0, 10000 + int(adjust))
    bps = _tdiv(_big(_get(rate, "bps")) * factor, 10000)
    flat = _tdiv(_big(_get(rate, "flat")) * factor, 10000)
    return {"rates": {op: {"bps": min(bps, 10000), "flat": str(flat)}}}


def quote_split(sub: Any, parent: Any, op: str, amount: str) -> Dict[str, str]:
    """What a sender under a sub-tenant pays: ``base`` from the parent's current
    rates adjusted by the sub's terms, ``overlay`` from the sub's own rates, each
    rounded down on its own; ``fee`` is the two together."""
    terms = _get(_get(sub, "feeConfig"), "terms")
    terms = terms if terms is not None else {}
    adjust = _get(terms, "baseAdjustBps")
    adjust = 0 if adjust is None else adjust
    base = quote_fee(adjusted_base(_get(_get(parent, "feeConfig"), "rates"), op, adjust), op, amount)
    overlay = quote_fee(_get(sub, "feeConfig"), op, amount)
    return {"base": base, "overlay": overlay, "fee": str(int(base) + int(overlay))}


def signing_mode(master: Any) -> str:
    """How a tenant proves a sender belongs to it: absent is ``"live"``, as on the ledger."""
    s = _get(master, "signing")
    if s is None:
        return "live"
    if not isinstance(s, dict) or s.get("mode") not in ("live", "membership"):
        raise ValueError("the tenant's signing mode is malformed")
    return s["mode"]


def tenant_member_hash(master: Any, sender_id: str) -> str:
    """The membership record's hash ``join`` writes for ``sender_id`` under
    ``master``: ``sha256(tenantId|subId|senderId|"varnir.tenant.member")``, where
    a sub names its parent and itself and a tenant with no parent names itself
    and ``""``."""
    parent_id = _get(master, "parentId")
    is_sub = isinstance(parent_id, str)
    tenant_id = parent_id if is_sub else _get(master, "tenantId")
    sub_id = _get(master, "tenantId") if is_sub else ""
    return _sha256_hex(f"{_js_str(tenant_id)}|{sub_id}|{sender_id}|varnir.tenant.member")


def _js_str(value: Any) -> str:
    # `undefined + "|"` in the reference writes "undefined"; keep that exact.
    return "undefined" if value is None else str(value)


def membership_problem(
    master: Any, sender_id: str, sender_state: Any, at: int
) -> Optional[VarnirError]:
    """Why ``sender_state`` holds no usable membership of ``master``, or
    ``None``. The same checks as the contract, in its order: the record (its
    hash), then the tenant's ``revokedBefore``. There is no membership lease
    (2026-11-30): ``tm.expires`` is not read. ``at`` is kept for callers."""
    tm = _get(sender_state, "tm")
    tenant = _get(master, "tenantId")
    if not isinstance(tm, dict) or tm.get("h") != tenant_member_hash(master, sender_id):
        return VarnirError(
            VarnirErrorCode.TENANT_NOT_MEMBER,
            f"This identity is not a member of tenant {tenant}: join it first "
            "(through the tenant's own app or gateway).",
        )
    revoked = _get(master, "revokedBefore")
    before = revoked if _is_safe_int(revoked) else 0
    issued = tm.get("issued")
    if not _is_safe_int(issued) or not issued > before:
        return VarnirError(
            VarnirErrorCode.TENANT_NOT_MEMBER,
            f"This identity's membership of tenant {tenant} was revoked: join again.",
        )
    return None


def _now_ms() -> int:
    return int(time.time() * 1000)


def _refuse(message: str) -> VarnirError:
    return VarnirError(VarnirErrorCode.VALIDATION, message)


def build_membership_transfer(
    *,
    crypto_transfer_id: str,
    namespace: str,
    from_identity: str,
    to_identity: str,
    network: str,
    token: str,
    amount: str,
    tenant_id: str,
    master: Any,
    sender_state: Any,
    expire: int,
    parent: Any = None,
    now: Optional[int] = None,
    owner_extra: Optional[Dict[str, Any]] = None,
    to_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The unsigned tagged transfer a member signs in ``membership`` signing,
    shaped exactly as the tenant gateway's ``/v1/prepare`` builds it.

    Returns ``{"tx", "shardId", "quote", "entryLabel"}``. ``quote`` is
    ``{"fee", "total"}`` plus ``"base"`` and ``"overlay"`` for a sub-tenant.

    Raises :class:`VarnirError`: ``TENANT_NEEDS_GATEWAY`` for a ``live``
    tenant, ``TENANT_NOT_MEMBER`` when the sender's ``tm`` record would be
    refused (no record, another hash, or revoked; no lease, ``expires`` unread), ``NOT_FOUND``,
    ``CONTRACT_REJECTED`` (suspended), ``VALIDATION`` for anything else. The
    first failing check wins, in the reference's order.
    """
    now = _now_ms() if now is None else now
    if not isinstance(tenant_id, str) or not _HEX64.fullmatch(tenant_id):
        raise _refuse("tenant.id must be the 64-character hex id of a tenant master")
    if (
        not isinstance(from_identity, str)
        or not isinstance(to_identity, str)
        or not _HEX64.fullmatch(from_identity)
        or not _HEX64.fullmatch(to_identity)
    ):
        raise _refuse("from and to must be 64-character hex identity ids")
    if not isinstance(amount, str) or not _DIGITS.fullmatch(amount) or int(amount) < 1:
        raise _refuse("amount must be a positive whole-number string")
    if (
        not isinstance(master, dict)
        or master.get("kind") != "varnir.tenant"
        or master.get("tenantId") != tenant_id
    ):
        raise VarnirError(VarnirErrorCode.NOT_FOUND, f"{tenant_id} is not a tenant stream")
    if _truthy(master.get("suspended")):
        raise VarnirError(
            VarnirErrorCode.CONTRACT_REJECTED,
            "This tenant is suspended: its tagged transfers are refused.",
        )
    cfg = master.get("feeConfig")
    if not isinstance(cfg, dict) or not _is_int(cfg.get("version")) or not _is_int(cfg.get("shards")):
        raise _refuse("The tenant has no usable fee config.")
    try:
        mode = signing_mode(master)
    except ValueError as exc:
        raise _refuse(str(exc)) from exc
    if mode != "membership":
        raise VarnirError(
            VarnirErrorCode.TENANT_NEEDS_GATEWAY,
            "This tenant signs every transfer (signing live): its tenant key must sign the "
            "shard, so send through the tenant gateway (/v1/prepare and /v1/submit).",
        )

    parent_id = master.get("parentId")
    is_sub = isinstance(parent_id, str)
    if parent_id is not None and not is_sub:
        raise _refuse("the tenant's parentId is malformed")
    if is_sub:
        if (
            not isinstance(parent, dict)
            or parent.get("kind") != "varnir.tenant"
            or parent.get("tenantId") != parent_id
            or not _truthy(parent.get("feeConfig"))
        ):
            raise VarnirError(
                VarnirErrorCode.NOT_FOUND, "The sub-tenant's parent master could not be read."
            )
        if parent.get("parentId") is not None:
            raise _refuse("A sub-tenant's parent cannot itself be a sub-tenant.")
        if parent.get("suspended") is not False:
            raise VarnirError(
                VarnirErrorCode.CONTRACT_REJECTED,
                "This sub-tenant's parent is suspended: its tagged transfers are refused.",
            )
        if not _is_int(_get(parent["feeConfig"], "version")):
            raise _refuse("The parent has no usable fee config.")

    # The ledger checks the lease at its own clock, at most at $expire: refuse a
    # lease that ends before then.
    problem = membership_problem(master, from_identity, sender_state, max(now, expire))
    if problem is not None:
        raise problem

    try:
        split = quote_split(master, parent, "transfer", amount) if is_sub else None
        fee = split["fee"] if split else quote_fee(cfg, "transfer", amount)
        index = shard_index_for(from_identity, cfg)
    except (ValueError, TypeError) as exc:
        raise _refuse(str(exc)) from exc
    shard_id = shard_stream_id(tenant_id, index)
    if is_sub:
        tag: Dict[str, Any] = {
            "id": tenant_id,
            "version": int(cfg["version"]),
            "parentVersion": int(parent["feeConfig"]["version"]),
            "maxFee": fee,
        }
    else:
        tag = {"id": tenant_id, "version": int(cfg["version"]), "maxFee": fee}

    owner: Dict[str, Any] = {
        "$stream": from_identity,
        "network": network,
        "token": token,
        "amount": amount,
        "tenant": tag,
    }
    owner.update(owner_extra or {})
    to: Dict[str, Any] = {"$stream": to_identity}
    to.update(to_extra or {})
    tx: Dict[str, Any] = {
        "$contract": contract_ref(crypto_transfer_id),
        "$namespace": namespace,
        "$entry": "transfer",
        "$i": {"owner": owner},
        "$o": {"to": to, "tenant": {"$stream": shard_id}},
        "$r": {"tenant": tenant_id},
        "$expire": expire,
    }
    if shards_synced(master, now):
        del tx["$r"]
    if is_sub:
        # Dropped-then-re-added lands after $expire, as in the reference.
        tx["$r"] = {**tx.get("$r", {}), "parent": parent_id}
    total = str(int(amount) + int(fee))
    quote: Dict[str, str] = (
        {"fee": fee, "total": total, "base": split["base"], "overlay": split["overlay"]}
        if split
        else {"fee": fee, "total": total}
    )
    return {
        "tx": tx,
        "shardId": shard_id,
        "quote": quote,
        "entryLabel": parent_id if is_sub else tenant_id,
    }


# ---- tag-free tenancy fees, client side (the tenancy-leave and tag-free-fees design
# B7; review M3/M4/R2 in the backlog). Mirrors chain-client tenant-tag.ts. ----


def membership_tenancy_id(sender_state: Any) -> Optional[str]:
    """The tenancy the sender's own membership record names (``tm.m``, 64 hex), or ``None``."""
    tm = _get(sender_state, "tm")
    m = tm.get("m") if isinstance(tm, dict) else None
    return m if isinstance(m, str) and _HEX64.fullmatch(m) else None


def identity_tenancy(sender_id: str, sender_state: Any, master: Any, parent: Any = None) -> Optional[str]:
    """The tenancy whose shard a send with no caller-named tenancy must name, or ``None`` to send untagged as
    before. Mirrors Varnir.CryptoTransfer's ``tenantOfIdentity``: the record names ``tm.m``; ``master`` is the tenant
    master there; ``tm.h`` hashes to it; ``tm.issued`` is after its ``revokedBefore``; ``suspended`` is exactly false;
    a sub's ``parent`` is a tenant master at its ``parentId`` that is not suspended; and it signs in ``membership``
    mode. Never names a tenancy the sender is not a member of."""
    m = membership_tenancy_id(sender_state)
    if m is None:
        return None
    tm = sender_state["tm"]
    if not isinstance(master, dict) or master.get("kind") != "varnir.tenant" or master.get("tenantId") != m:
        return None
    if tm.get("h") != tenant_member_hash(master, sender_id):
        return None
    revoked = master.get("revokedBefore")
    before = revoked if _is_safe_int(revoked) else 0
    issued = tm.get("issued")
    if not _is_safe_int(issued) or not issued > before:
        return None
    if master.get("suspended") is not False:
        return None
    if isinstance(master.get("parentId"), str):
        if not isinstance(parent, dict) or parent.get("kind") != "varnir.tenant" or parent.get("tenantId") != master["parentId"]:
            return None
        if parent.get("suspended") is not False:
            return None
    try:
        if signing_mode(master) != "membership":
            return None
    except ValueError:
        return None
    return m


#: The ledger's refusals of a tagged transfer that mean tag-free fees (``tenantFeeFromIdentity``) are off: a tag the
#: client added on its own is then sent once more untagged.
SWITCH_OFF_TAG_REFUSALS = (
    re.compile(r"a shard named without a tenant id needs tag-free fees"),
    re.compile(r"a tenant-tagged transfer cannot be held for co-signing yet"),
    re.compile(r"a key with a spending policy cannot send a tenant-tagged transfer"),
    re.compile(r"this tenant is out of credits"),
)


def is_switch_off_tag_refusal(message: str) -> bool:
    """Whether a ledger refusal is one of :data:`SWITCH_OFF_TAG_REFUSALS`."""
    return any(r.search(message or "") for r in SWITCH_OFF_TAG_REFUSALS)


#: The untagged retry's refusal once tag-free fees are on: the first refusal is then the one raised.
NAME_ITS_SHARD = re.compile(r"belongs to a tenancy: name its shard")


def proposal_escrow_shard(proposal_doc: Any) -> Optional[str]:
    """R2: the shard a confirm of a co-sign proposal names as ``$o.tenant`` (its tenancy fee is held in escrow,
    ``tenantFee.state == "held"``), or ``None``."""
    e = _get(proposal_doc, "tenantFee")
    if not isinstance(e, dict) or e.get("state") != "held":
        return None
    shard = e.get("shard")
    return shard if isinstance(shard, str) and _HEX64.fullmatch(shard) else None


def fee_bound_shape(tx: Dict[str, Any], quote_fee: str, max_fee: Optional[str]) -> Dict[str, Any]:
    """The shape a member's self-tagged transfer is sent in (chain-client ``feeBoundShape``), from the gateway-shape
    ``tx`` :func:`build_membership_transfer` returns, the fee quoted at build time and the caller's OPTIONAL cap
    (smallest unit; optional by Adam's decision of 2026-11-30, HIGHLY RECOMMENDED: pass the fee the user was shown).
    The ledger: no cap, the send processes (refused if the fee is above 3% of the amount, and refused right after a fee rise
    until a cap is signed); fee <= cap, it processes; fee > cap, it fails.

    * A cap: the tagged form, ``maxFee`` = the cap (``id`` and ``$r.tenant`` kept). Below the quote, or not a
      whole-number string: VALIDATION, nothing signed.
    * No cap: the tag-free form: no ``id``, no ``maxFee``, no ``$r.tenant`` (``parentVersion`` and ``$r.parent`` kept
      for a sub). Returns a copy."""
    out = copy.deepcopy(tx)
    tag = out["$i"]["owner"]["tenant"]
    if max_fee is not None:
        if not isinstance(max_fee, str) or not re.fullmatch(r"[0-9]{1,40}", max_fee):
            raise _refuse("max_tenant_fee must be a whole-number string in the asset's smallest unit")
        if int(quote_fee) > int(max_fee):
            raise _refuse(
                f"This identity's tenancy now charges a fee of {quote_fee} on this transfer, above the {max_fee} agreed. "
                "Nothing was signed; review the fee and send again."
            )
        tag["maxFee"] = max_fee
        return out
    tag.pop("id", None)
    tag.pop("maxFee", None)
    if isinstance(out.get("$r"), dict):
        out["$r"].pop("tenant", None)
        if not out["$r"]:
            del out["$r"]
    return out


def quote_member_fee(master: Any, parent: Any, op: str, amount: str) -> Dict[str, str]:
    """The fee ``op`` (``"transfer"`` or ``"withdrawal"``) carries for ``amount`` under ``master`` (and ``parent`` for
    a sub-tenancy): :func:`quote_split` for a sub, ``{"fee": quote_fee(...)}`` otherwise (chain-client
    ``quoteMemberFee``). Raises ``ValueError`` for a fee config the quote cannot use."""
    if isinstance(_get(master, "parentId"), str):
        return quote_split(master, parent, op, amount)
    return {"fee": quote_fee(_get(master, "feeConfig"), op, amount)}


def build_member_withdrawal(
    *,
    tx: Dict[str, Any],
    from_identity: str,
    amount: str,
    tenant_id: str,
    master: Any,
    sender_state: Any,
    parent: Any = None,
    max_fee: Optional[str] = None,
) -> Dict[str, Any]:
    """W2, the member-paid L1 withdrawal (chain-client ``buildMemberWithdrawal``; B6 of
    the tenancy-leave and tag-free-fees design).

    ``tx`` is the plain withdrawal (``$entry`` ``"sign"``, as :func:`varnir.transactions.send_tx` builds it); it is
    not changed. The copy returned names the member's shard UNSIGNED in ``$o.tenant`` and the fee bound
    ``$i.owner.tenant = {version, [parentVersion,] [maxFee]}``: never an ``id`` (that would be the tenant-paid kind)
    and never ``$r.tenant`` (the ledger prices it from the shard's locked copy). A sub-tenancy adds ``parentVersion``
    and ``$r.parent``. ``$expire`` stays last.

    Returns ``{"tx", "shardId", "quote", "entryLabel"}``; ``quote`` is ``{"fee", "total"}`` (plus ``"base"`` and
    ``"overlay"`` for a sub), priced from ``rates.withdrawal``.

    Raises :class:`VarnirError`: ``VALIDATION`` (a bad id or amount, an unusable fee config, a ``max_fee`` that is not
    a whole-number string or is below the fee quoted now: nothing signed), ``NOT_FOUND`` (not a tenant master, or a
    sub's parent unreadable), ``TENANT_NEEDS_GATEWAY`` (``live`` signing), ``TENANT_NOT_MEMBER``.
    """
    if not isinstance(tenant_id, str) or not _HEX64.fullmatch(tenant_id):
        raise _refuse("the tenancy id must be the 64-character hex id of a tenant master")
    if not isinstance(amount, str) or not _DIGITS.fullmatch(amount) or int(amount) < 1:
        raise _refuse("amount must be a positive whole-number string")
    if not isinstance(master, dict) or master.get("kind") != "varnir.tenant" or master.get("tenantId") != tenant_id:
        raise VarnirError(VarnirErrorCode.NOT_FOUND, f"{tenant_id} is not a tenant stream")
    cfg = master.get("feeConfig")
    if not isinstance(cfg, dict) or not _is_int(cfg.get("version")) or not _is_int(cfg.get("shards")):
        raise _refuse("The tenant has no usable fee config.")
    try:
        mode = signing_mode(master)
    except ValueError as exc:
        raise _refuse(str(exc)) from exc
    if mode != "membership":
        raise VarnirError(
            VarnirErrorCode.TENANT_NEEDS_GATEWAY,
            "This tenant signs every operation (signing live): withdraw through the tenant gateway.",
        )
    parent_id = master.get("parentId")
    is_sub = isinstance(parent_id, str)
    if is_sub and (
        not isinstance(parent, dict)
        or parent.get("kind") != "varnir.tenant"
        or parent.get("tenantId") != parent_id
        or not _truthy(parent.get("feeConfig"))
        or not _is_int(_get(parent.get("feeConfig"), "version"))
    ):
        raise VarnirError(VarnirErrorCode.NOT_FOUND, "The sub-tenant's parent master could not be read.")
    problem = membership_problem(master, from_identity, sender_state, _now_ms())
    if problem is not None:
        raise problem
    try:
        quote = quote_member_fee(master, parent, "withdrawal", amount)
        index = shard_index_for(from_identity, cfg)
    except (ValueError, TypeError) as exc:
        raise _refuse(str(exc)) from exc
    if max_fee is not None:
        if not isinstance(max_fee, str) or not _DIGITS.fullmatch(max_fee):
            raise _refuse("max_tenant_fee must be a whole-number string in the asset's smallest unit")
        if int(quote["fee"]) > int(max_fee):
            raise _refuse(
                f"This identity's tenancy now charges a fee of {quote['fee']} on this withdrawal, above the {max_fee} "
                "agreed. Nothing was signed; review the fee and send again."
            )
    shard_id = shard_stream_id(tenant_id, index)
    out = copy.deepcopy(tx)
    tag: Dict[str, Any] = {"version": int(cfg["version"])}
    if is_sub:
        tag["parentVersion"] = int(parent["feeConfig"]["version"])
    if max_fee is not None:
        tag["maxFee"] = max_fee
    out["$i"]["owner"]["tenant"] = tag
    out["$o"] = {**(out.get("$o") or {}), "tenant": {"$stream": shard_id}}
    if isinstance(out.get("$r"), dict):
        out["$r"].pop("tenant", None)
    if is_sub:
        out["$r"] = {**(out.get("$r") or {}), "parent": parent_id}
    if "$expire" in out:
        # The reference stamps $expire at signing, after $o: keep it last (key order is the signed bytes).
        out["$expire"] = out.pop("$expire")
    return {
        "tx": out,
        "shardId": shard_id,
        "quote": {**quote, "total": str(int(amount) + int(quote["fee"]))},
        "entryLabel": parent_id if is_sub else tenant_id,
    }
