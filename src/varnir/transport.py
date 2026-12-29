"""HTTP to the gateways and the scanner API.

Ported from ``gateway-get.ts`` and ``send-to-any-node.ts``. See
https://docs.varnir.site/sdk/core-contract section 8.

Two rules carry over, and both matter more than they look:

**Failover walks the list, it does not retry the same host.** A gateway that is
down stays down for the length of a call; trying it twice wastes the timeout
budget that the next, working host needs.

**Failover is only safe because the signed bytes do not change.** A transaction
is signed once and the same bytes are offered to each node, so the ledger's own
deduplication sees one transaction however many nodes heard it. That is NOT
true of a caller-level retry, which rebuilds with a fresh expiry and so a fresh
umid - a different transaction, i.e. a double send. See core-contract section 7.

Uses only the standard library: a client SDK that drags in ``requests`` for
four HTTP calls has made itself harder to install for no benefit.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence

from .errors import VarnirError, VarnirErrorCode, classify_rejection_message

__all__ = [
    "gateway_get",
    "gateway_post",
    "send_to_any_node",
    "LedgerRejection",
    "GatewayHttpError",
]

DEFAULT_TIMEOUT = 15.0


class GatewayHttpError(VarnirError):
    """An HTTP-level failure from a single gateway attempt (a non-2xx status),
    carrying that status so a caller can tell "this gateway said 404" from any
    other failure without inspecting ``.message``.

    Ported from ``gateway-get.ts``'s ``GatewayHttpError``. It IS a
    :class:`VarnirError` (``NOT_FOUND`` for a 404, ``NODE_UNREACHABLE``
    otherwise), so an existing ``except VarnirError`` catches it unchanged -
    only a caller that reads ``.status`` (new) sees anything different. Added
    for :meth:`VarnirClient.send`'s address-lookup routing, which needs to
    distinguish "not a Varnir address" (404) from a real outage.
    """

    def __init__(self, status: int, message: str) -> None:
        code = (
            VarnirErrorCode.NOT_FOUND
            if status == 404
            else VarnirErrorCode.NODE_UNREACHABLE
        )
        super().__init__(code, message)
        self.status = status


class LedgerRejection(VarnirError):
    """The ledger received the transaction, understood it, and refused it.

    Distinct from a transport failure on purpose: a rejection is an answer, and
    re-sending the identical bytes will earn the identical refusal. Only
    transport failures are worth another host.
    """

    def __init__(
        self,
        message: str,
        *,
        raw: Any = None,
        after_transport_failure: bool = False,
        umid: Optional[str] = None,
        errors: Optional[Sequence[str]] = None,
    ) -> None:
        super().__init__(classify_rejection_message(message), message)
        self.raw = raw
        #: True when, within this send_to_any_node call, an earlier node
        #: failed at the transport level (timeout, dropped connection,
        #: unreadable reply) before this node answered. That earlier node may
        #: have COMMITTED the transaction and only lost the reply, in which
        #: case this "rejection" is the next node refusing a duplicate or a
        #: now-stale stream position - the money may already have moved. A
        #: caller must then treat the outcome as unknown, not as a clean
        #: refusal it can edit and retry. Also true, with no transport
        #: failure, for an answer that does not say whether the transaction
        #: committed: "Result not confirmed", "Transaction Expired",
        #: "Transaction Exists", "Could not check whether ...", no commits
        #: with no errors, or a reply with no ``$summary``.
        self.after_transport_failure = after_transport_failure
        #: The transaction to look up, when an undecided answer names it (the
        #: new umid when the node resent it under one). Not finding it does
        #: not prove that nothing committed.
        self.umid = umid
        #: Every error the node gave, in its order. ``message`` is one of them.
        self.errors: List[str] = list(errors) if errors else [message]


#: The entry node's own answers that do not decide the transaction. Anchored: a
#: contract's refusal that merely quotes one of them is still a refusal.
_UNDECIDED = re.compile(
    r"(Result not confirmed\b|Transaction (Expired|Exists)\b"
    r"|Could not check whether [0-9a-f]{64} was already accepted\b)"
)
_NOT_CONFIRMED = re.compile(r"Result not confirmed\b")
_STREAM_NAME_EXISTS = re.compile(r"Stream Name Exists", re.IGNORECASE)


def _umid_named(error: str) -> Optional[str]:
    """The umid an undecided answer names: the one the node resent the
    transaction under when it says so."""
    resent = re.search(r"\(resent as ([0-9a-f]{64})\)\Z", error)
    if resent:
        return resent.group(1)
    named = re.search(r"[0-9a-f]{64}", error)
    return named.group(0) if named else None


def _rejection_of(parsed: Any, had_transport_failure: bool) -> LedgerRejection:
    """The rejection for a node's answer in which nothing committed.

    Every error is read: an undecided one is the message wherever it is in the
    list, so ``code`` is never that of the refusal beside it (a caller would
    act on that). The one exception is onboarding's "Stream Name Exists": that
    name is taken whatever became of this transaction.
    """
    summary = parsed.get("$summary") if isinstance(parsed, dict) else None
    listed = summary.get("errors") if isinstance(summary, dict) else None
    errors = ["" if e is None else str(e) for e in listed] if isinstance(listed, list) else []
    undecided = next((e for e in errors if _NOT_CONFIRMED.match(e)), None)
    if undecided is None:
        undecided = next((e for e in errors if _UNDECIDED.match(e)), None)
    if undecided is not None:
        return LedgerRejection(
            next((e for e in errors if _STREAM_NAME_EXISTS.search(e)), undecided),
            raw=parsed,
            after_transport_failure=True,
            umid=_umid_named(undecided),
            errors=errors,
        )
    if errors:
        return LedgerRejection(
            errors[0], raw=parsed, after_transport_failure=had_transport_failure, errors=errors
        )
    if isinstance(summary, dict):
        said = "the ledger answered no commits and no errors"
    else:
        said = f"the node answered without a result ({json.dumps(parsed)[:200]})"
    return LedgerRejection(
        f"{said}: the outcome is unknown", raw=parsed, after_transport_failure=True
    )


#: Sent on every request. urllib's own default ("Python-urllib/3.x") is refused with 403 by the testnet's edge, so
#: without an explicit one every call failed with NODE_UNREACHABLE (found 2026-10-28 running the README example).
USER_AGENT = "varnir-python/0.1"


#: A body longer than this is no answer (spec rule 2): a hostile node cannot make the client buffer without end.
MAX_BODY_BYTES = 8 * 1024 * 1024
_CHUNK = 64 * 1024


class Exchange:
    """A handle on ONE in-flight request so another thread can tear it down.

    ``urlopen``'s timeout is per socket operation, so a node that trickles or
    streams forever outlasts it, and merely ceasing to wait leaves the reader
    thread downloading for ever. The worker registers its socket here; the
    caller's deadline then ``abort()``s it, which wakes the blocked read with an
    error and ends the thread. ``deadline`` (monotonic) is also checked between
    body chunks.
    """

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self.aborted = False

    def attach(self, sock: Optional[socket.socket]) -> None:
        with self._lock:
            self._sock = sock
            late = self.aborted
        if late:
            self._close(sock)

    def abort(self) -> None:
        with self._lock:
            self.aborted = True
            sock = self._sock
        self._close(sock)

    @staticmethod
    def _close(sock: Optional[socket.socket]) -> None:
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)  # wakes a recv blocked in another thread
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


_local = threading.local()


class _TrackedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        super().connect()
        ex = getattr(_local, "exchange", None)
        if ex is not None:
            ex.attach(self.sock)


class _TrackedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        super().connect()
        ex = getattr(_local, "exchange", None)
        if ex is not None:
            ex.attach(self.sock)


class _TrackedHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):  # type: ignore[no-untyped-def]
        return self.do_open(_TrackedHTTPConnection, req)


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):  # type: ignore[no-untyped-def]
        return self.do_open(_TrackedHTTPSConnection, req)


def _request(url: str, *, body: Optional[bytes], timeout: float) -> str:
    headers = {"user-agent": USER_AGENT, "accept": "application/json"}
    if body is not None:
        headers["content-type"] = "application/json"
    req = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method="POST" if body is not None else "GET",
    )
    ex: Optional[Exchange] = getattr(_local, "exchange", None)
    if ex is None:
        with urllib.request.urlopen(req, timeout=timeout) as response:  # noqa: S310
            return response.read().decode("utf-8")
    # Bounded path (node reads): socket reachable for teardown, body capped, total deadline.
    opener = urllib.request.build_opener(_TrackedHTTP, _TrackedHTTPS)
    with opener.open(req, timeout=timeout) as response:  # noqa: S310
        chunks = []
        total = 0
        while True:
            if ex.aborted or time.monotonic() >= ex.deadline:
                raise TimeoutError("node read deadline reached")
            chunk = response.read(_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                raise ValueError("reply longer than the 8 MB cap")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8")


def _walk(
    base_urls: Sequence[str],
    path: str,
    *,
    body: Optional[bytes] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> str:
    """Try each host in turn; return the first answer.

    Raises :class:`GatewayHttpError` when the LAST host's failure was a
    distinct HTTP status (carrying it as ``.status``), else
    :class:`VarnirError` with ``NODE_UNREACHABLE``.
    """
    if not base_urls:
        raise VarnirError(
            VarnirErrorCode.NODE_UNREACHABLE, "no hosts configured for this network"
        )
    suffix = path if path.startswith("/") else f"/{path}"
    last: Optional[BaseException] = None
    last_status: Optional[int] = None
    for base in base_urls:
        try:
            return _request(f"{base.rstrip('/')}{suffix}", body=body, timeout=timeout)
        except urllib.error.HTTPError as exc:
            # A distinct HTTP status (e.g. 404) - kept so the LAST host's
            # status can be surfaced via GatewayHttpError below, the same way
            # gateway-get.ts's own fallback does.
            last = exc
            last_status = exc.code
            continue
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            # Transport only. A distinct HTTP status is handled above.
            last = exc
            last_status = None
            continue
    message = f"none of the {len(base_urls)} hosts answered {suffix}: {last}"
    # Same message every caller has always seen - only the thrown error's
    # shape gains a `.status` when the LAST gateway's failure was a distinct
    # HTTP status, so a new caller can branch on that without any existing
    # caller's behaviour changing.
    if last_status is not None:
        raise GatewayHttpError(last_status, message)
    raise VarnirError(VarnirErrorCode.NODE_UNREACHABLE, message, cause=last)


def _json_or_text(raw: str) -> Any:
    """``raw`` parsed as JSON, else the text itself.

    minigate's routes do not reply with JSON consistently on the
    not-found/error path - some send a bare, unquoted plain-text string (for
    example ``Invalid UMID`` or ``Stream not found``) even with a 200 - so a
    body that does not parse is an ANSWER, not a failure. Ported from
    ``gateway-get.ts``; callers branch on ``isinstance(..., str)``.
    """
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def gateway_get(
    gateways: Sequence[str], path: str, *, timeout: float = DEFAULT_TIMEOUT
) -> Any:
    """GET from the first gateway that answers: the parsed JSON, or the plain
    text when the body is not JSON (see :func:`_json_or_text`)."""
    return _json_or_text(_walk(gateways, path, timeout=timeout))


def gateway_post(
    gateways: Sequence[str],
    path: str,
    payload: Dict[str, Any],
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> Any:
    """POST to the first gateway that answers, parsed as JSON."""
    body = json.dumps(payload).encode("utf-8")
    return _json_or_text(_walk(gateways, path, body=body, timeout=timeout))


def send_to_any_node(
    nodes: Sequence[str],
    signed_body: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    """Offer one already-signed transaction to each node until one answers.

    ``signed_body`` is the exact serialised envelope that was signed. It is
    passed through as a string rather than re-serialised from a dict, because
    re-serialising is not guaranteed to reproduce the same bytes - and the
    bytes ARE the signed message.

    Raises :class:`LedgerRejection` when the ledger refuses (an answer), and
    :class:`VarnirError` with ``NODE_UNREACHABLE`` when nobody answered (not an
    answer), ``retryable`` false: a node may have committed it. A rejection with ``after_transport_failure`` is an unknown
    outcome: check the ledger before sending again.

    This walks ``nodes`` itself rather than going through :func:`_walk`,
    because a later node's rejection must know whether an EARLIER node in this
    same call failed at the transport level - a plain retry-the-list helper
    has nowhere to carry that. A rejection (an answer) stops the loop
    immediately, exactly as before - it is never retried against the next
    node, because every node in a Varnir network reaches the same consensus,
    and resending a rejected transaction's bytes is a known crash hazard on
    the live network. Only a transport-level failure (connect error, timeout,
    or an unreadable/non-JSON reply) moves on to the next node.

    Activeledger can answer with a non-2xx HTTP status AND a valid, parseable
    ledger rejection body - ``urlopen`` raises :class:`urllib.error.HTTPError`
    for that before this function ever sees the body. That is still an
    ANSWER, not a transport failure: the body is read off the error and
    parsed exactly like a 200 body would be. Only when THAT body is missing
    or not JSON does the HTTPError count as a transport failure and move on.
    """
    last_transport_error: Optional[BaseException] = None
    had_transport_failure = False
    body_bytes = signed_body.encode("utf-8")
    for node in nodes:
        try:
            raw = _request(f"{node.rstrip('/')}/", body=body_bytes, timeout=timeout)
            parsed = json.loads(raw)
        except urllib.error.HTTPError as exc:
            try:
                parsed = json.loads(exc.read().decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                last_transport_error = exc
                had_transport_failure = True
                continue
        except (
            urllib.error.URLError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ) as exc:
            last_transport_error = exc
            had_transport_failure = True
            continue

        # Activeledger reports a refusal inside a 200 body, so the HTTP status
        # is not the outcome. But the outcome is `$summary.commit`, NOT the
        # presence of `$summary.errors`, and confusing the two is a double-send
        # bug that has already been observed on a live four-node network.
        #
        # A node lagging one revision behind votes no with "Input Stream
        # Position Incorrect" while the other three carry the transaction to
        # consensus. The response then contains BOTH an error and a commit.
        # Reading the error as a failure tells the caller nothing happened
        # when money has moved - and the natural response, a retry, moves it
        # again. Measured: same amount and destination, proposed twice 0.7s
        # apart.
        #
        # The three shapes, measured rather than assumed:
        #   clean success     {total:3, vote:3, commit:1}            streams created
        #   genuine rejection {total:4, vote:0, commit:0, errors:4}  no streams
        #   committed anyway  {total:4, vote:3, commit:1, errors:1}  streams created
        #
        # `commit` counts nodes that committed and is 1 even on a clean
        # success - the response returns once the origin node commits rather
        # than waiting for the rest - so the test is `commit > 0`, never
        # `commit == total`.
        # Any other answer (nothing committed, no `$summary`, JSON that is not
        # an object) stops the loop too: these bytes are never replayed to the
        # next node.
        summary = parsed.get("$summary") if isinstance(parsed, dict) else None
        commit = summary.get("commit") if isinstance(summary, dict) else None
        try:
            commits = int(commit or 0)
        except (TypeError, ValueError, OverflowError):
            commits = 0  # not a number, so it does not say that anything committed
        if not commits > 0:
            raise _rejection_of(parsed, had_transport_failure)

        # Errors on a COMMITTED transaction are left in place for a caller
        # that wants them. They are a signal about node health, not about
        # whether the transaction happened.
        return parsed

    raise VarnirError(
        VarnirErrorCode.NODE_UNREACHABLE,
        f"none of the {len(nodes)} nodes answered /: {last_transport_error}",
        cause=last_transport_error,
        # Any of them may have committed it and lost the reply.
        retryable=not had_transport_failure,
    )
