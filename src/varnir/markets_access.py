"""The text a user signs (as a Varnir signed message) to join an operator's
prediction markets, or to leave them; and the tenant membership record helper.

Ported from ``markets-access-message.ts`` and ``tenant-membership.ts``. It says
in plain words what signing does, naming the operator as the page showed it, and
starts with a fixed tag line so a wallet can recognise such a request. The
tenant id binds it to one operator; the nonce and time make it a one-time
request. A join can never be replayed as a leave: the texts differ.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

__all__ = [
    "MARKETS_ACCESS_JOIN_PREFIX",
    "MARKETS_ACCESS_LEAVE_PREFIX",
    "MARKETS_OPERATOR_NAME",
    "markets_access_message",
    "membership_master_of",
]

MARKETS_ACCESS_JOIN_PREFIX = "Markets access: join\n"
MARKETS_ACCESS_LEAVE_PREFIX = "Markets access: leave\n"

#: An operator name as a brand may spell it (Varnir.Tenants brand.name): 1 to 32
#: letters, digits, spaces or . & ' -
MARKETS_OPERATOR_NAME = re.compile(r"^[A-Za-z0-9 .&'-]{1,32}$")

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def markets_access_message(fields: Dict[str, Any], action: str = "join") -> str:
    """The text to sign. ``fields`` has ``operator``, ``tenant``, ``identity``,
    ``nonce`` and ``at`` (ms since epoch); ``action`` is ``"join"`` or
    ``"leave"``."""
    if action == "leave":
        words = (
            f"{MARKETS_ACCESS_LEAVE_PREFIX}Leave {fields['operator']} markets: "
            "stop showing my activity on its scanner."
        )
    else:
        words = (
            f"{MARKETS_ACCESS_JOIN_PREFIX}Join {fields['operator']} markets "
            "and show my activity on its scanner."
        )
    return (
        f"{words}\ntenant: {fields['tenant']}\nidentity: {fields['identity']}"
        f"\nnonce: {fields['nonce']}\ntime: {fields['at']}"
    )


def membership_master_of(tm: Any) -> Optional[str]:
    """The tenant master id a membership record names (``tm.m``), or ``None`` for
    an older record without one, a malformed value, or no record. Pass the
    ``tm`` field of an identity stream, not the whole stream."""
    if not isinstance(tm, dict):
        return None
    m = tm.get("m")
    return m if isinstance(m, str) and _HEX64.match(m) else None
