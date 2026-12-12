"""Stream reads straight from the public ledger nodes, accepted only when enough nodes agree.

Ported from the TypeScript SDK's ``src/node-read.ts``; the spec is
the tenant-tag and node-reads port spec sections 1 and 2.

Every Activeledger node serves ``POST /a/stream`` with the body
``{"$streams": [id, ...]}`` (``GET`` is 403, and any ``:volatile`` id makes the
whole request 403). The reply is a JSON array in no promised order: the state
document, the ``<id>:stream`` meta (its ``umid`` is the last transaction that
wrote the stream), or ``{"_id": id, "locked": true}`` while a transaction is
writing the stream on that node. An id the node does not hold has no element.

An id's answer from one node is its STATE: the state ``_rev``, the meta
``umid`` and the state document itself, compared as canonical JSON. A node that
times out, refuses, sends something that is not an array, or reports the stream
locked gives NO answer for that id. "Not held" is an answer too, so "not found"
also needs a quorum in strict mode. The read succeeds when the largest group has at least
``quorum`` members and is strictly larger than every other group (strict mode,
``quorum`` >= 2). With the default ``quorum`` of 1 the nodes are asked ONE AT A
TIME in order and the first usable answer for an id is believed as sent
("not found" included); only ids a node gave no answer for go to the next node.

The reply is unsigned. The ledger still recomputes the shard, the fee and the
membership when it runs a transaction, so a wrong read ends in a refusal or a
fee no higher than the signed ``maxFee``.
"""

from __future__ import annotations

import json
import math
import re
import socket
import threading
import time
import urllib.error
from decimal import Decimal
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Union

from . import transport
from .errors import VarnirError, VarnirErrorCode

__all__ = [
    "DEFAULT_NODE_READ_QUORUM",
    "DEFAULT_NODE_READ_TIMEOUT",
    "NodeReadResult",
    "canonical_sorted_json",
    "read_streams_from_nodes",
    "validate_quorum",
]

#: Nodes that must return the same state before a read is accepted (1 = one node, asked in order).
DEFAULT_NODE_READ_QUORUM = 1
#: Per-node wait for a ``POST /a/stream`` answer, in seconds.
DEFAULT_NODE_READ_TIMEOUT = 10.0
#: Deepest JSON a node's answer may nest; deeper is hostile and gives no answer.
MAX_JSON_DEPTH = 512
#: Most values (scalars, containers and object keys together) one node reply may
#: hold. The 8 MB body cap does not bound the PARSED tree: ``[],[],...`` is
#: three bytes a value and an empty list costs ~56 bytes, so 8 MB would become
#: hundreds of MB per node, four nodes at once. Counted BEFORE ``json.loads``
#: builds anything (the stdlib parser offers no hook while it builds lists),
#: stopping at the budget so the scan itself is bounded.
MAX_VALUES = 1_000_000

# The scan runs over slices of the body so that nothing it allocates grows with
# the body, and so it can yield the GIL and honour the per-node deadline between
# slices. Per slice: backslash escapes are removed first (a pair `\x` is never a
# string boundary and never a value), which leaves strings as plain `"[^"]*"`
# spans found with str.find, so no regex backtracking state exists at all. A
# lone backslash ending a slice carries over as "the next char is escaped"; an
# open string carries over as in_str; a bare scalar cut by a slice boundary is
# counted once. Malformed text is json.loads's to refuse, in linear time.
_SLICE = 64 * 1024
_ESCAPE = re.compile(r"\\[\s\S]")
# One value start per match: a quote (string or key), an opening bracket, or a
# bare scalar. Closers, commas, colons and whitespace are not values.
_TOKEN = re.compile(r'[\s,:\]}]*("|[\[{]|[^\s,:\[\]{}"]+)')


def _exceeds_value_budget(raw: str, deadline: Optional[float] = None) -> bool:
    n = 0
    in_str = False
    esc = False
    prev_bare = False
    match = _TOKEN.match
    for start in range(0, len(raw), _SLICE):
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("value scan past the deadline")
        time.sleep(0)  # let other threads run between slices
        s = raw[start : start + _SLICE]
        if esc:
            s = s[1:]
            esc = False
        s = _ESCAPE.sub("", s)
        if s.endswith("\\"):
            s = s[:-1]
            esc = True
        p = 0
        if in_str:
            q = s.find('"')
            if q < 0:
                continue
            in_str = False
            p = q + 1
        end = len(s)
        prev = prev_bare
        prev_bare = False
        while True:
            m = match(s, p)
            if m is None:
                break
            tok = m.group(1)
            p = m.end()
            if tok == '"':
                n += 1
                q = s.find('"', p)
                if q < 0:
                    in_str = True
                    break
                p = q + 1
            elif tok[0] in "[{":
                n += 1
            else:
                if not (prev and m.start(1) == 0):
                    n += 1
                prev_bare = p == end
            prev = False
        if n > MAX_VALUES:
            return True
    return False


@dataclass(frozen=True)
class NodeReadResult:
    """One id's outcome. ``doc`` is the agreed state document, or ``None`` when
    the quorum agrees the stream does not exist. ``reason`` (only when not
    ``ok``) says what the nodes answered, for the caller's error message."""

    ok: bool
    doc: Optional[Dict[str, Any]] = None
    reason: str = ""


def _js_number(value: float) -> str:
    """A finite double as ``JSON.stringify`` writes it (shortest round-trip
    digits; positional between 1e-6 and 1e21, else exponent with no zero pad)."""
    if value == 0:
        return "0"  # also -0.0
    r = repr(value)
    if 1e-6 <= abs(value) < 1e21:
        return format(Decimal(r).normalize(), "f")
    mant, _, exp = r.partition("e")
    sign = "-" if exp.startswith("-") else "+"
    return f"{mant}e{sign}{exp.lstrip('+-').lstrip('0') or '0'}"


def _scalar(value: Any) -> str:
    """A scalar as ``JSON.stringify`` writes it, after reducing every number to
    the one IEEE double it parses to (TS has no other number type, so
    ``9007199254740993`` and ``9007199254740992`` must agree). A non-finite
    number (``1e999``) raises ``ValueError``: JSON cannot carry it, and writing
    it as ``null`` would let a hostile node agree with an honest ``null``."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (int, float)):
        try:
            f = float(value)
        except OverflowError:
            raise ValueError("non-finite number") from None
        if not math.isfinite(f):
            raise ValueError("non-finite number")
        return _js_number(f)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _as_compared(value: Any) -> Any:
    """A copy of ``value`` holding exactly what the key compared: every number
    reduced to its one double (an integral one as an ``int``, as ``json.loads``
    of the key would give). Iterative, like the canonicaliser. Raises
    ``ValueError`` on a non-finite number (already refused by the key)."""
    root: List[Any] = [None]
    stack: List[Any] = [(value, root, 0)]
    while stack:
        v, parent, slot = stack.pop()
        if isinstance(v, list):
            new: Any = [None] * len(v)
            parent[slot] = new
            stack.extend((c, new, n) for n, c in enumerate(v))
        elif isinstance(v, dict):
            new = {}
            parent[slot] = new
            for k, c in v.items():
                new[k] = None
                stack.append((c, new, k))
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            f = float(v)
            if not math.isfinite(f):
                raise ValueError("non-finite number")
            parent[slot] = int(f) if f.is_integer() and abs(f) < 1e21 else f
        else:
            parent[slot] = v
    return root[0]


class _Raw(str):
    """Pre-rendered output text on the canonicaliser's work stack."""


def canonical_sorted_json(value: Any) -> str:
    """JSON with object keys sorted (by UTF-16 code unit, as JavaScript sorts)
    at every level, arrays in order, no whitespace. The same document gives the
    same string on every node. NOT the signing serialisation, which keeps the
    caller's key order.

    ``value`` is level 0 (the node read passes the ``[_rev, umid, state]``
    array); a value at level ``MAX_JSON_DEPTH`` is accepted and one level
    deeper raises ``ValueError``. Iterative (explicit stack), so the limit does
    not depend on the caller's stack depth."""
    out: List[str] = []
    stack: List[Any] = [(value, 0)]
    while stack:
        item = stack.pop()
        if isinstance(item, _Raw):
            out.append(item)
            continue
        v, d = item
        if d > MAX_JSON_DEPTH:
            raise ValueError(f"JSON nested deeper than {MAX_JSON_DEPTH} levels")
        if isinstance(v, list):
            out.append("[")
            stack.append(_Raw("]"))
            for n in range(len(v) - 1, -1, -1):
                stack.append((v[n], d + 1))
                if n:
                    stack.append(_Raw(","))
        elif isinstance(v, dict):
            out.append("{")
            stack.append(_Raw("}"))
            keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
            for n in range(len(keys) - 1, -1, -1):
                stack.append((v[keys[n]], d + 1))
                stack.append(_Raw(json.dumps(keys[n], ensure_ascii=False) + ":"))
                if n:
                    stack.append(_Raw(","))
        else:
            out.append(_scalar(v))
    return "".join(out)


def validate_quorum(quorum: Any) -> int:
    if isinstance(quorum, bool) or not isinstance(quorum, int) or quorum < 1:
        raise VarnirError(
            VarnirErrorCode.VALIDATION,
            "node_read_quorum must be a whole number of at least 1 (1 = one node, "
            f"2 or more = that many nodes must agree); got {quorum!r}.",
        )
    return quorum


def _refuse_constant(name: str) -> Any:
    # NaN / Infinity / -Infinity are not JSON: the whole reply is unparseable (spec rule 6).
    raise ValueError(f"not JSON: {name}")


def _ask_node(node: str, body: bytes, timeout: float) -> Union[List[Any], str]:
    """One node's reply array, or a short reason it gave none."""
    try:
        raw = transport._request(f"{node.rstrip('/')}/a/stream", body=body, timeout=timeout)
        if _exceeds_value_budget(raw, time.monotonic() + timeout):
            return f"reply holds more than {MAX_VALUES} values"
        parsed = json.loads(
            raw,
            parse_constant=_refuse_constant,
            parse_int=lambda t: int(t) if len(t) <= 300 else float(t),
        )
    except urllib.error.HTTPError as exc:
        return f"HTTP {exc.code}"
    except (TimeoutError, socket.timeout):
        return f"timed out after {timeout:g} s"
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return f"timed out after {timeout:g} s"
        return f"unreachable ({exc.reason})"
    except Exception as exc:  # noqa: BLE001 - connection errors, bad JSON/UTF-8, RecursionError
        return f"unreachable ({type(exc).__name__})"
    return parsed if isinstance(parsed, list) else "not an array"


def _answer_for(node: int, reply: Union[List[Any], str], stream_id: str) -> Dict[str, Any]:
    try:
        return _answer_for_unsafe(node, reply, stream_id)
    except Exception as exc:  # noqa: BLE001 - hostile JSON must give no answer, never raise
        return {"node": node, "none": f"unreadable ({type(exc).__name__})"}


def _ask_all(nodes: Sequence[str], body: bytes, timeout: float) -> List[Union[List[Any], str]]:
    """Ask every node at once under ONE total deadline of ``timeout`` seconds
    each (urllib's own timeout is per socket operation, so a node trickling
    bytes could outlast it). A node not done by then gives no answer; its
    socket is shut down so the worker thread ends, and a late reply is ignored."""
    replies: List[Union[List[Any], str]] = [f"timed out after {timeout:g} s"] * len(nodes)
    done = [False] * len(nodes)
    deadline = time.monotonic() + timeout
    exchanges = [transport.Exchange(deadline) for _ in nodes]

    def work(i: int) -> None:
        transport._local.exchange = exchanges[i]
        try:
            r = _ask_node(nodes[i], body, timeout)
        except BaseException as exc:  # noqa: BLE001 - never let a worker die silently
            r = f"unreachable ({type(exc).__name__})"
        if not done[i]:
            replies[i] = r
            done[i] = True

    threads = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(len(nodes))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    out: List[Union[List[Any], str]] = []
    for i in range(len(nodes)):
        # Freeze the slot: a reply landing after this point is ignored.
        if not done[i]:
            done[i] = True
            replies[i] = f"timed out after {timeout:g} s"
        # Tear the exchange down so the worker ends instead of downloading on (spec rule 2).
        exchanges[i].abort()
        out.append(replies[i])
    return out


def _answer_for_unsafe(node: int, reply: Union[List[Any], str], stream_id: str) -> Dict[str, Any]:
    if isinstance(reply, str):
        return {"node": node, "none": reply}
    docs = [d for d in reply if isinstance(d, dict)]
    state = next((d for d in docs if d.get("_id") == stream_id), None)
    meta = next((d for d in docs if d.get("_id") == f"{stream_id}:stream"), None)
    if (state is not None and state.get("locked") is True and "_rev" not in state) or (
        meta is not None and meta.get("locked") is True and "_rev" not in meta
    ):
        return {"node": node, "none": "locked"}
    if state is None:
        return {"node": node, "key": "absent", "label": "not found", "doc": None}
    rev = state.get("_rev")
    if not isinstance(rev, str):
        return {"node": node, "none": "no _rev"}
    umid = meta.get("umid") if meta is not None and isinstance(meta.get("umid"), str) else None
    return {
        "node": node,
        "key": canonical_sorted_json([rev, umid, state]),
        "label": f"_rev {rev} umid {umid or 'none'}",
        "doc": _as_compared(state),
    }


def read_streams_from_nodes(
    nodes: Sequence[str],
    ids: Sequence[str],
    *,
    quorum: int = DEFAULT_NODE_READ_QUORUM,
    timeout: float = DEFAULT_NODE_READ_TIMEOUT,
) -> Dict[str, NodeReadResult]:
    """Read ``ids`` (bare stream ids, no ``:`` suffix) from every node at once
    and return, per id, the state at least ``quorum`` nodes agree on.

    Never raises for a node failure: a read that cannot reach a quorum comes
    back ``NodeReadResult(ok=False, reason=...)``. Raises ``VarnirError``
    (``VALIDATION``) only for a bad id or a bad quorum.
    """
    validate_quorum(quorum)
    for stream_id in ids:
        if not isinstance(stream_id, str) or stream_id == "" or ":" in stream_id:
            raise VarnirError(
                VarnirErrorCode.VALIDATION,
                f"A node read takes bare stream ids (no ':' suffix); got {stream_id!r}.",
            )
    def body_for(want: Sequence[str]) -> bytes:
        return json.dumps(
            {"$streams": [s for i in want for s in (i, f"{i}:stream")]}, separators=(",", ":")
        ).encode("utf-8")

    if quorum == 1:
        seen: Dict[str, List[str]] = {i: [] for i in ids}
        single: Dict[str, NodeReadResult] = {}
        pending = list(dict.fromkeys(ids))
        for n, node in enumerate(nodes):
            if not pending:
                break
            reply = _ask_all([node], body_for(pending), timeout)[0]
            for stream_id in pending:
                a = _answer_for(n, reply, stream_id)
                if "key" in a:
                    single[stream_id] = NodeReadResult(ok=True, doc=a["doc"])
                else:
                    seen[stream_id].append(f"node {n + 1}: {a['none']}")
            pending = [i for i in pending if i not in single]
        for stream_id in pending:
            single[stream_id] = NodeReadResult(
                ok=False,
                reason=f"none of the {len(nodes)} ledger nodes gave a usable answer ({'; '.join(seen[stream_id])})",
            )
        return single

    body = body_for(ids)
    replies = _ask_all(nodes, body, timeout) if nodes else []

    results: Dict[str, NodeReadResult] = {}
    for stream_id in ids:
        answers = [_answer_for(i, r, stream_id) for i, r in enumerate(replies)]
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for a in answers:
            if "key" in a:
                groups.setdefault(a["key"], []).append(a)
        ranked = sorted(groups.values(), key=len, reverse=True)
        if ranked and len(ranked[0]) >= quorum and (len(ranked) < 2 or len(ranked[1]) < len(ranked[0])):
            results[stream_id] = NodeReadResult(ok=True, doc=ranked[0][0]["doc"])
            continue
        seen = "; ".join(
            f"node {a['node'] + 1}: {a['label'] if 'key' in a else a['none']}" for a in answers
        )
        results[stream_id] = NodeReadResult(
            ok=False,
            reason=f"{quorum} of {len(nodes)} ledger nodes must return the same state, and they did not ({seen})",
        )
    return results
