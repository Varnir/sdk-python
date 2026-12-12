"""The tenancy side of paying a ledger invoice (``Varnir.CryptoTransfer`` ``payinvoice``).

Ported from the TypeScript SDK's ``src/invoice-tenancy.ts``: which invoices name a shard, which
shard is the creator's, and whether the tenancy can price the payment now. Pure apart from the
``read_stream`` callback, which the caller backs with agreed ledger node reads. The shared vectors
``pay-invoice-tenancy.json`` (``creatorShard``, ``unpriceable``) pin every answer.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Optional, Tuple

from .tenant_tag import COPY_EPOCH, shard_index_for, shard_stream_id

__all__ = ["invoice_tenancy_of", "invoice_creator_shard", "invoice_unpriceable"]

_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_SAFE = 2**53 - 1


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_int(value: Any) -> bool:
    return _is_int(value) and abs(value) <= _MAX_SAFE


def invoice_tenancy_of(inv: Dict[str, Any]) -> str:
    """``"hub"`` (tenantId null: must NOT be named), ``"malformed"`` (paid fee-free, left unnamed) or
    ``"tenancy"`` (must name the creator's shard)."""
    if inv.get("tenantId") is None and "tenantId" in inv:
        return "hub"
    tenant_id = inv.get("tenantId")
    fees = inv.get("fees")
    if (
        not isinstance(tenant_id, str)
        or not _HEX64.fullmatch(tenant_id)
        or not isinstance(fees, dict)
        or not isinstance(fees.get("service"), dict)
    ):
        return "malformed"
    return "tenancy"


def _copy_fee_config(st: Any, tenant_id: str) -> Optional[Dict[str, Any]]:
    copy = st.get("copy") if isinstance(st, dict) else None
    if isinstance(copy, dict) and copy.get("tenantId") == tenant_id:
        fc = copy.get("feeConfig")
        return fc if isinstance(fc, dict) else None
    return None


def _is_shard_of(st: Any, tenant_id: str, index: int) -> bool:
    return (
        isinstance(st, dict)
        and st.get("kind") == "varnir.tenant.shard"
        and st.get("tenantId") == tenant_id
        and _is_int(st.get("index"))
        and st["index"] == index
    )


def _follow_copies(
    tenant_id: str, creator: str, index: int, read_stream: Callable[[str], Any]
) -> Tuple[str, Any]:
    """From shard ``index``, follows the shards' own copies until one places the creator on itself."""
    tried = []
    while True:
        tried.append(index)
        shard_id = shard_stream_id(tenant_id, index)
        st = read_stream(shard_id)
        if not _is_shard_of(st, tenant_id, index):
            raise ValueError("the creator shard is not a shard of the tenancy")
        fc = _copy_fee_config(st, tenant_id)
        if fc is None:
            return shard_id, st
        try:
            nxt = shard_index_for(creator, fc)
        except (ValueError, TypeError, KeyError):
            # The copy cannot place anyone: the contract reads it as malformed and pays fee-free.
            return shard_id, st
        if nxt == index:
            return shard_id, st
        if nxt in tried or len(tried) >= 3:
            raise ValueError("the tenancy's shard copies disagree on the creator's shard")
        index = nxt


def invoice_creator_shard(
    tenant_id: str, creator: str, read_stream: Callable[[str], Any]
) -> Tuple[str, Any]:
    """The creator's shard of the invoice's tenancy, as the contract proves it: ``(shard_id, state)``.

    Starts from the master's fee config, then follows the shard's copy (during a reshard the copy may
    still place the creator elsewhere). The contract never reads the master, so when the master cannot
    be read, cannot place the creator, or points at a shard the node does not have yet, it starts again
    from shard 0's copy. Raises ``ValueError`` (the reason) when no shard can be worked out.
    """
    try:
        master = read_stream(tenant_id)
        if not isinstance(master, dict) or master.get("kind") != "varnir.tenant" or master.get("tenantId") != tenant_id:
            raise ValueError("not the tenant master")
        return _follow_copies(tenant_id, creator, shard_index_for(creator, master.get("feeConfig")), read_stream)
    except Exception as exc:  # noqa: BLE001 - any failure here falls back to shard 0, as the reference
        first: Exception = exc
    try:
        s0 = read_stream(shard_stream_id(tenant_id, 0))
        fc = _copy_fee_config(s0, tenant_id) if _is_shard_of(s0, tenant_id, 0) else None
        if fc is None:
            raise first
        start = shard_index_for(creator, fc)
    except Exception:  # noqa: BLE001
        raise first
    return _follow_copies(tenant_id, creator, start, read_stream)


def invoice_unpriceable(st: Any, tenant_id: str, now_ms: int) -> Optional[str]:
    """Why the contract would refuse a payment of an open invoice priced from shard state ``st`` as
    "retry later", or ``None``. Mirrors ``ledgerInvoiceFeeContext``."""
    copy = st.get("copy") if isinstance(st, dict) else None
    if not isinstance(copy, dict):
        return "the shard holds no fee config copy yet"
    if copy.get("epoch") != COPY_EPOCH or isinstance(copy.get("epoch"), bool):
        return "the shard's fee config copy is from another contract epoch"
    valid_until = copy.get("validUntil")
    if not _is_safe_int(valid_until) or not now_ms <= valid_until:
        return "the shard's fee config copy has lapsed"
    fc = copy.get("feeConfig")
    if (
        copy.get("tenantId") != tenant_id
        or not _is_safe_int(copy.get("seq"))
        or not isinstance(fc, dict)
        or not _is_int(fc.get("version"))
    ):
        return "the shard's fee config copy is malformed"
    if copy.get("suspended") is not False or isinstance(copy.get("parentId"), str):
        return None
    prices = copy.get("creditPrices") if isinstance(copy.get("creditPrices"), dict) else {}
    price = prices.get("invoice.service")
    if not _is_int(price) or price < 1 or price > 1000000:
        return "the tenancy has no invoice.service credit price"
    return None
