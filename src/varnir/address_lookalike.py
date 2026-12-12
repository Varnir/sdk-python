"""Address poisoning: is a destination a LOOKALIKE of one the user already pays?

Ported from the TypeScript SDK's ``src/address-lookalike.ts``
(the address-poisoning design). An attacker sends dust from an address
that shares the first and last few characters with one the victim uses, hoping
the victim later copies the lookalike out of their history. This pure function
is the one rule every client uses, so they all agree.

TRUSTED means addresses the user has PAID or SAVED (contacts), plus their own
wallets. NEVER pass addresses that have only sent TO the user: that is exactly
where the attacker's dust address lives.

A ``None`` result means "no lookalike" ONLY if the address parsed. An
unparseable candidate also gives ``None``, so callers must first validate the
exact string they will send (:func:`varnir.address.assert_valid_l1_address`) and
pass that same string here. Cleaning it differently would silently switch this
check off.

STRONG: the first 3 and last 4 characters match. WEAK: the first 2 and last 2,
or 6 or more at ONE end alone - a banner, not a stop.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence

from .networks import network_family

__all__ = [
    "Lookalike",
    "LOOKALIKE_STRONG",
    "LOOKALIKE_WEAK",
    "LOOKALIKE_ONE_END",
    "comparable_part",
    "same_l1_address",
    "find_lookalike",
]

#: (leading, trailing) characters that must match for a strong lookalike.
LOOKALIKE_STRONG = (3, 4)
#: (leading, trailing) characters that must match for a weak lookalike.
LOOKALIKE_WEAK = (2, 2)
#: Matching characters at one end alone that make a weak lookalike.
LOOKALIKE_ONE_END = 6

_BASE58 = "[1-9A-HJ-NP-Za-km-z]"
_EVM = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TRON = re.compile(rf"^T{_BASE58}{{33}}$")
_BECH32 = re.compile(r"^(?:bc|tb|bcrt)1[a-z0-9]{10,}$", re.IGNORECASE)
_LEGACY = re.compile(rf"^[123mn]{_BASE58}{{25,34}}$")


@dataclass(frozen=True)
class Lookalike:
    """The trusted address (as given) a candidate resembles, how strongly, and
    how many leading (``start``) and trailing (``end``) characters of the
    comparable part match."""

    of: str
    level: str
    start: int
    end: int


def comparable_part(network: str, address: Any) -> Optional[Dict[str, str]]:
    """The part of an address that is compared, normalised, tagged with its kind
    so different kinds never meet. ``None`` for anything that is not an address
    of a kind we compare (an unknown network, a malformed or empty string)."""
    family = network_family(network) if isinstance(network, str) else None
    if family is None or not isinstance(address, str):
        return None
    a = address.strip()
    if family == "evm":
        if _EVM.match(a):
            return {"kind": "evm", "part": a[2:].lower(), "full": a.lower()}
        return None
    if family == "tron":
        if _TRON.match(a):
            return {"kind": "tron", "part": a[1:], "full": a}
        return None
    if family == "bitcoin":
        # bech32 / bech32m: one case only; drop hrp + `1` + the witness-version
        # letter (q = v0, p = taproot).
        if _BECH32.match(a) and (a == a.lower() or a == a.upper()):
            lower = a.lower()
            hrp = 4 if lower.startswith("bcrt") else 2
            return {"kind": "bech32", "part": lower[hrp + 2 :], "full": lower}
        # Legacy base58 (1, 3, m, n, 2): drop the version character; case matters.
        if _LEGACY.match(a):
            return {"kind": "base58", "part": a[1:], "full": a}
    return None


def _shared_prefix(a: str, b: str) -> int:
    i = 0
    for x, y in zip(a, b):
        if x != y:
            break
        i += 1
    return i


def _shared_suffix(a: str, b: str, limit: int) -> int:
    i = 0
    maximum = min(len(a), len(b), limit)
    while i < maximum and a[len(a) - 1 - i] == b[len(b) - 1 - i]:
        i += 1
    return i


def same_l1_address(network: str, a: str, b: str) -> bool:
    """True when both are the same address on this network (case rules above)."""
    x = comparable_part(network, a)
    y = comparable_part(network, b)
    return bool(x and y and x["kind"] == y["kind"] and x["full"] == y["full"])


def find_lookalike(network: str, candidate: str, trusted: Sequence[str]) -> Optional[Lookalike]:
    """The trusted address ``candidate`` most resembles, or ``None``.

    ``trusted`` is every address for THIS network the user has PAID or SAVED
    (never inbound-only senders). A candidate equal to a trusted address is
    known, not a lookalike.
    """
    c = comparable_part(network, candidate)
    if not c or not isinstance(trusted, (list, tuple)):
        return None
    # Base58 kinds are matched ignoring case at the ends; equality stays exact.
    folded = c["kind"] in ("tron", "base58")

    def cmp(part: str) -> str:
        return part.lower() if folded else part

    c_part = cmp(c["part"])
    best: Optional[Lookalike] = None
    best_score = -1
    for k in trusted:
        p = comparable_part(network, k)
        if not p or p["kind"] != c["kind"]:
            continue
        # The very same address is known, not a lookalike.
        if p["full"] == c["full"]:
            return None
        p_part = cmp(p["part"])
        # Same compared part but a different prefix (bc1q vs bc1p, 1 vs 3) or
        # only a different case on a base58 kind: as close as it gets.
        if p_part == c_part:
            score = 2000 + len(c_part)
            if score > best_score:
                best_score = score
                best = Lookalike(of=k, level="strong", start=len(c_part), end=0)
            continue
        start = _shared_prefix(c_part, p_part)
        # Suffix is counted only up to what the prefix has not already covered.
        end = _shared_suffix(c_part, p_part, min(len(c_part), len(p_part)) - start)
        if start >= LOOKALIKE_STRONG[0] and end >= LOOKALIKE_STRONG[1]:
            level: Optional[str] = "strong"
        elif (
            (start >= LOOKALIKE_WEAK[0] and end >= LOOKALIKE_WEAK[1])
            or start >= LOOKALIKE_ONE_END
            or end >= LOOKALIKE_ONE_END
        ):
            level = "weak"
        else:
            level = None
        if level is None:
            continue
        score = (1000 if level == "strong" else 0) + start + end
        if score > best_score:
            best_score = score
            best = Lookalike(of=k, level=level, start=start, end=end)
    return best
