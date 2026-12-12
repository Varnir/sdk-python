"""Building the ``$tx`` objects the ledger signs.

See https://docs.varnir.site/sdk/core-contract sections 1.4, 2.8 and 3.

**Key order is the contract, not a style choice.** The signature is over the
serialised bytes, and Python dicts preserve insertion order (3.7+), so the
order these functions write keys in IS the order that gets signed. Reordering
one line here produces a transaction the ledger refuses with 1220 "Signature
Incorrect" - a message that says nothing about field order and sends you
looking at your key.

Three rules that a port gets wrong by being reasonable:

1. **``$expire`` is always appended LAST.** In the reference it is assigned
   onto an already-built object, which in JavaScript appends. Never write it
   inline in the middle.
2. **``onboard`` and key-change omit ``$entry`` ENTIRELY** - not ``None``, not
   ``''``. The key is absent.
3. **An optional field that was not supplied is absent**, never present-and-
   null. ``{"to": None}`` and an omitted ``to`` serialise differently, so two
   peers that disagree about which to send disagree about the bytes, for what
   should be the identical transaction.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

__all__ = [
    "LEDGER_TX_TTL_MS",
    "stamp_expiry",
    "onboard_tx",
    "send_tx",
    "transfer_on_ledger_tx",
    "key_change_tx",
    "envelope",
]

#: Three minutes, matching minigate's ``Chain.getExpire``. The client's own
#: send-and-failover budget sits well inside this window.
LEDGER_TX_TTL_MS = 3 * 60 * 1000


def stamp_expiry(tx: Dict[str, Any], fixed_expire_at: Optional[int] = None) -> Dict[str, Any]:
    """Append ``$expire``, last, and return the same dict.

    ``$expire`` does two jobs: it makes the transaction's umid deterministic so
    the ledger dedupes it network-wide instead of running it twice, and it
    stops a captured transaction being replayed later.

    ``fixed_expire_at`` IS the idempotency mechanism. Re-running a failed call
    with the same value rebuilds the identical bytes and therefore the identical
    umid, which the ledger dedupes. Re-running WITHOUT it takes a fresh
    ``time.time()``, producing a new umid - a different transaction, which for a
    payment means sending it twice. See core contract section 7.
    """
    tx["$expire"] = (
        int(fixed_expire_at)
        if fixed_expire_at is not None
        else int(time.time() * 1000) + LEDGER_TX_TTL_MS
    )
    return tx


def onboard_tx(public_key: str, key_type: str, contract: str, namespace: str) -> Dict[str, Any]:
    """``$contract, $namespace, $i{otk{publicKey,type}}, $expire``.

    Self-signed, and **no ``$entry``** - the key is absent, not empty.
    """
    tx: Dict[str, Any] = {
        "$contract": contract,
        "$namespace": namespace,
        "$i": {"otk": {"publicKey": public_key, "type": key_type}},
    }
    return stamp_expiry(tx)


def send_tx(
    *,
    identity: str,
    network: str,
    token: str,
    amount: str,
    to: Optional[str],
    contract: str,
    namespace: str,
    fixed_expire_at: Optional[int] = None,
    ref: Optional[str] = None,
    repeat: bool = False,
) -> Dict[str, Any]:
    """``$contract, $namespace, $entry, $i{owner{$stream,network,token,amount[,to][,ref][,repeat]}}, $r{}, $expire``.

    ``to`` is **omitted entirely** when not supplied - an L1 withdrawal names a
    destination, an L2 credit does not, and the two must not serialise the same.

    ``ref`` and ``repeat`` - the repeat-payment guard's fields - are appended
    LAST inside ``$i.owner``, after every other key including ``to``, and
    ``repeat`` only when ``True``. Matches the TypeScript reference's
    ``repeatFields`` wire order exactly.
    """
    owner: Dict[str, Any] = {
        "$stream": identity,
        "network": network,
        "token": token,
        "amount": amount,
    }
    if to is not None:
        owner["to"] = to
    if ref is not None:
        owner["ref"] = ref
    if repeat:
        owner["repeat"] = True

    tx: Dict[str, Any] = {
        "$contract": contract,
        "$namespace": namespace,
        "$entry": "sign",
        "$i": {"owner": owner},
        "$r": {},
    }
    return stamp_expiry(tx, fixed_expire_at)


def transfer_on_ledger_tx(
    *,
    identity: str,
    network: str,
    token: str,
    amount: str,
    to_identity: str,
    contract: str,
    namespace: str,
    wallet: Optional[str] = None,
    to_address: Optional[str] = None,
    fixed_expire_at: Optional[int] = None,
    ref: Optional[str] = None,
    repeat: bool = False,
) -> Dict[str, Any]:
    """``$contract, $namespace, $entry, $i{owner{...}}, $o{to{$stream[,wallet]}}, $expire``.

    Note there is no ``$r`` here and no ``to`` inside ``$i.owner`` - an L2
    transfer names its destination as an OUTPUT stream, which is a different
    shape from :func:`send_tx`, not a variation of it.

    ``to_address``, when given, is written LAST inside ``$i.owner`` (after
    ``amount``) as ``toAddress`` - the L1 address this transfer stands in for
    when it was raised on behalf of an address-routed ``send()``. Audit/display
    only: the contract still credits ``to_identity``/``wallet``, never this
    string.

    ``wallet``, when given, is written inside ``$o.to`` right after
    ``$stream`` - the recipient's own wallet stream id, when ``to_identity``
    was resolved from an L1 address rather than named directly. The contract
    checks it against that wallet's own on-ledger owner and refuses the
    credit if they no longer match (e.g. the wallet's owner was since
    recovered to a successor identity).

    Both are OMITTED, not ``None``, when not supplied - matching every other
    optional field this module writes.

    ``ref`` and ``repeat`` - the repeat-payment guard's fields - are appended
    LAST inside ``$i.owner``, after ``toAddress``, and ``repeat`` only when
    ``True``. Matches the TypeScript reference's ``repeatFields`` wire order.
    """
    owner: Dict[str, Any] = {
        "$stream": identity,
        "network": network,
        "token": token,
        "amount": amount,
    }
    if to_address is not None:
        owner["toAddress"] = to_address
    if ref is not None:
        owner["ref"] = ref
    if repeat:
        owner["repeat"] = True

    to: Dict[str, Any] = {"$stream": to_identity}
    if wallet is not None:
        to["wallet"] = wallet

    tx: Dict[str, Any] = {
        "$contract": contract,
        "$namespace": namespace,
        "$entry": "transfer",
        "$i": {"owner": owner},
        "$o": {"to": to},
    }
    return stamp_expiry(tx, fixed_expire_at)


def key_change_tx(
    *,
    identity: str,
    role_input: Dict[str, Any],
    contract: str,
    namespace: str,
) -> Dict[str, Any]:
    """``$contract, $namespace, $i{owner{$stream, ...roleInput}}, $expire``.

    **No ``$entry``**, same as onboard. ``role_input`` is spread after
    ``$stream``, so its own key order is part of the signed bytes too.
    """
    owner: Dict[str, Any] = {"$stream": identity}
    owner.update(role_input)

    tx: Dict[str, Any] = {
        "$contract": contract,
        "$namespace": namespace,
        "$i": {"owner": owner},
    }
    return stamp_expiry(tx)


def envelope(tx: Dict[str, Any], sigs: Dict[str, str], *, self_sign: bool = False) -> Dict[str, Any]:
    """Wrap a signed ``$tx`` for submission.

    ``$sigs`` is keyed by **the ledger stream id being signed for**, never by
    the ``$i`` object key. Keying it ``'owner'`` fails with "Input Signature
    Incorrect". The one exception is onboard, which has no identity yet and so
    uses the literal ``'otk'`` - matching the ``$i`` key it set.
    """
    out: Dict[str, Any] = {"$tx": tx, "$sigs": sigs}
    if self_sign:
        out["$selfsign"] = True
    return out
