"""Whether tag-free tenancy fees (``tenantFeeFromIdentity`` on Varnir.CryptoTransfer) are on, read from the public
ledger nodes. Port of the TypeScript SDK's ``src/tag-free-switch.ts`` (shared vectors ``pay-invoice-mb.json``
``switchReads``).

The switch is contract data: each node serves ``<CryptoTransfer id>:data`` to ``POST /a/stream``, the switch at
``data.tenantFeeFromIdentity``; the contract reads it as on only when ``enabled`` is exactly ``true``. Contract data is
node-local and the ledger decides by majority, so this answers ON only when MORE THAN HALF of the configured nodes each
serve a document with ``enabled is True``. Anything else is OFF: a node that does not answer, times out, answers too
much, serves no such document, or reads off; no nodes configured; a contract id that is not 64 hex. A node listed twice
(the same URL) is asked and counted once.

Never raises. Answers are cached per (contract id, node list) for :data:`TAG_FREE_SWITCH_CACHE_S`, in memory only; a
read no node answered is OFF, cached for :data:`TAG_FREE_SWITCH_FAILED_CACHE_S` only. ``fresh=True`` skips the cached
answer and asks the nodes now (a signer's last check before signing); it still fails closed and still stores what it
read.
"""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from . import node_read

__all__ = [
    "TAG_FREE_SWITCH_CACHE_S",
    "TAG_FREE_SWITCH_FAILED_CACHE_S",
    "TAG_FREE_SWITCH_TIMEOUT_S",
    "clear_tag_free_switch_cache",
    "read_tag_free_fees_on_from_nodes",
]

#: How long an answer (ON or OFF) is reused before the nodes are asked again.
TAG_FREE_SWITCH_CACHE_S = 120.0
#: How long a read that no node answered (OFF) is reused: short, so a recovered node set is read again soon.
TAG_FREE_SWITCH_FAILED_CACHE_S = 30.0
#: Per-node wait for the switch read; the nodes are asked at once, so this bounds the whole read.
TAG_FREE_SWITCH_TIMEOUT_S = 5.0

_HEX64 = re.compile(r"[0-9a-f]{64}")
_cache: Dict[str, Tuple[bool, float]] = {}
_lock = threading.Lock()


def clear_tag_free_switch_cache() -> None:
    """Forgets every cached answer (tests, or a caller that must read afresh)."""
    with _lock:
        _cache.clear()


def _reads_on(reply: Union[List[Any], str], data_id: str) -> bool:
    """One node's reply: whether it serves the ``:data`` document with the switch exactly on."""
    if isinstance(reply, str):
        return False
    try:
        doc = next((d for d in reply if isinstance(d, dict) and d.get("_id") == data_id), None)
        data = doc.get("data") if doc is not None else None
        sw = data.get("tenantFeeFromIdentity") if isinstance(data, dict) else None
        return isinstance(sw, dict) and sw.get("enabled") is True
    except Exception:  # noqa: BLE001 - hostile JSON reads off, never raises
        return False


def read_tag_free_fees_on_from_nodes(
    nodes: Sequence[str],
    crypto_transfer_id: str,
    *,
    timeout: Optional[float] = None,
    now: Optional[Callable[[], float]] = None,
    fresh: bool = False,
) -> bool:
    """True only when more than half of ``nodes`` serve ``<crypto_transfer_id>:data`` with
    ``tenantFeeFromIdentity.enabled is True`` (see the module doc). Cached; never raises; fails closed (False)."""
    try:
        # One vote per node: the same URL listed twice is asked once and counted once.
        unique = list(dict.fromkeys(nodes))
        if not isinstance(crypto_transfer_id, str) or not _HEX64.fullmatch(crypto_transfer_id) or not unique:
            return False
        clock = now or time.monotonic
        key = f"{crypto_transfer_id}|{','.join(unique)}"
        with _lock:
            hit = _cache.get(key)
        if hit is not None and clock() < hit[1] and fresh is not True:
            return hit[0]
        data_id = f"{crypto_transfer_id}:data"
        body = json.dumps({"$streams": [data_id]}, separators=(",", ":")).encode("utf-8")
        replies = node_read._ask_all(unique, body, timeout if timeout is not None else TAG_FREE_SWITCH_TIMEOUT_S)
        # No node answered at all: OFF, remembered only briefly.
        if all(isinstance(r, str) for r in replies):
            with _lock:
                _cache[key] = (False, clock() + TAG_FREE_SWITCH_FAILED_CACHE_S)
            return False
        on_votes = sum(1 for r in replies if _reads_on(r, data_id))
        on = on_votes * 2 > len(unique)
        with _lock:
            _cache[key] = (on, clock() + TAG_FREE_SWITCH_CACHE_S)
        return on
    except Exception:  # noqa: BLE001 - fails closed
        return False
