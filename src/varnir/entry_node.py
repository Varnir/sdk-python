"""One entry node per shared stream.

Ported from the TypeScript SDK's ``src/entry-node.ts`` (``entryNodeOrder``,
``tenantEntryLabel``, ``sendToStreamNode``).

When several transactions that write the SAME stream enter through DIFFERENT
nodes at once, none commits (each node locks the stream for its own entry
transaction and votes the others down) and the stream stays locked for about
70 s. Through one node the same load runs in order. So a transaction that
writes a tenant's shard is sent through the node chosen from the tenant
family's label, the same node every gateway and minigate picks.

The choice is rendezvous hashing over the POSITIONS of the configured nodes,
not their URLs, so ``ledger_nodes`` must list the same nodes in the same order
(node1, node2, node3, node4) as the gateways do.
"""

from __future__ import annotations

import hashlib
import random as _random
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, TypeVar

from .transport import LedgerRejection, send_to_any_node

__all__ = [
    "tenant_entry_label",
    "entry_node_order",
    "is_lock_refusal",
    "lock_retry_delay",
    "send_to_stream_node",
]

T = TypeVar("T")

_LOCK_REFUSAL = re.compile(r"Busy Locks|IBL01")


def tenant_entry_label(tenant_id: str) -> str:
    """The label every tenant-scoped write is routed by: the tenant id, lower case."""
    return tenant_id.lower()


def entry_node_order(nodes: Sequence[T], stream_id: str) -> List[T]:
    """``nodes`` in rendezvous order for ``stream_id``: the first is the entry
    node, each next one is where to go when the ones before it are unreachable.
    Score is ``sha256("<stream>#<position>")`` as hex, highest first, ties by
    position."""
    scored = [
        (hashlib.sha256(f"{stream_id}#{i}".encode("utf-8")).hexdigest(), node)
        for i, node in enumerate(nodes)
    ]
    # reverse=True keeps equal scores in their original (position) order.
    scored.sort(key=lambda s: s[0], reverse=True)
    return [node for _, node in scored]


def is_lock_refusal(message: str) -> bool:
    """A refusal because the stream was locked by another transaction."""
    return _LOCK_REFUSAL.search(message) is not None


def lock_retry_delay(attempt: int, base: float, rand: Callable[[], float]) -> float:
    """Seconds to wait before retry ``attempt`` (1-based): doubling from
    ``base``, jittered to 50-100%."""
    return base * 2 ** (attempt - 1) * (0.5 + rand() / 2)


def send_to_stream_node(
    nodes: Sequence[str],
    signed_body: str,
    *,
    label: str,
    timeout: Optional[float] = None,
    attempts: int = 4,
    base_delay: float = 0.25,
    rand: Optional[Callable[[], float]] = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> Dict[str, Any]:
    """``send_to_any_node``, entering at the node chosen by ``label``.

    Failover is ``send_to_any_node``'s own (only a node that did not answer
    moves on, here to the next node in the label's order). A lock refusal is
    the one rejection retried: the identical signed bytes are sent again after
    a jittered wait, at most ``attempts`` times in all, then the refusal is
    raised as it is. A refusal after a transport failure is never retried (the
    earlier node may have committed it), and on a resend "Transaction Exists"
    is marked an unknown outcome (``after_transport_failure``), never a clean
    refusal the caller may edit and send again.
    """
    ordered = entry_node_order(nodes, tenant_entry_label(label))
    rand = rand or _random.random
    sleep = sleep or time.sleep
    kwargs: Dict[str, Any] = {} if timeout is None else {"timeout": timeout}
    attempt = 1
    while True:
        try:
            return send_to_any_node(ordered, signed_body, **kwargs)
        except LedgerRejection as exc:
            if attempt > 1 and "Transaction Exists" in exc.message:
                raise LedgerRejection(
                    exc.message, raw=exc.raw, after_transport_failure=True
                ) from exc
            retry = (
                not exc.after_transport_failure
                and is_lock_refusal(exc.message)
                and attempt < attempts
            )
            if not retry:
                raise
            sleep(lock_retry_delay(attempt, base_delay, rand))
            attempt += 1
