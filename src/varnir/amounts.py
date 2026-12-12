"""Amount encoding: decimal strings in, raw integer strings out.

A faithful port of ``toRawAmount`` / ``fromRawAmount`` in
the TypeScript SDK's ``src/networks.ts``. See
https://docs.varnir.site/sdk/core-contract section 4.

**No float appears anywhere in this module, and none ever should.** A float
cannot hold 18 decimal places - at wei scale the rounding error is whole
tokens - so the money path is strings and ``int`` only, and a float argument is
refused rather than quietly coerced.

Three behaviours here look like strictness for its own sake and are not. Each
is copied deliberately from the reference implementation, and the golden
vectors in ``tests/vectors/core.json`` pin all three:

1. **Amounts are non-negative.** A negative amount is a direction, and
   direction is expressed by which way a transfer goes, never by a sign on the
   number.
2. **Excess precision is an error, even when the extra digits are zeros.**
   ``'1.0000001'`` at 6 decimals is refused rather than truncated, because
   truncating moves a different amount of money than the caller wrote.
3. **An amount that rounds to zero is refused.** ``'0.1'`` at 0 decimals would
   otherwise become a transfer of nothing that looks like it succeeded.
"""

from __future__ import annotations

import re
from typing import Union

__all__ = ["to_raw_amount", "from_raw_amount"]

# Non-negative decimal. Mirrors /^\d*(\.\d*)?$/ - note both sides may be empty,
# so '.5' and '5.' parse, but '' and '.' are rejected below.
_PLAIN_DECIMAL = re.compile(r"^\d*(\.\d*)?$")
_DIGITS = re.compile(r"^\d+$")


def _reject_float(value: object, where: str) -> None:
    # bool subclasses int, and int is a valid amount, so only float is refused.
    if isinstance(value, float):
        raise TypeError(
            f"{where} must be a string or int, not a float: a float cannot hold "
            f"18 decimals, so {value!r} may have lost precision before this "
            f"call. Pass the amount as a string."
        )


def to_raw_amount(amount: Union[str, int], decimals: int) -> str:
    """``'1.5'`` at 6 decimals -> ``'1500000'``.

    Pure string arithmetic: the point is removed and the fraction padded, never
    multiplied by ``10 ** decimals`` as a float.

    Raises ``ValueError`` for a negative or malformed amount, for more
    precision than the asset can represent, or for an amount that would round
    to zero.
    """
    _reject_float(amount, "amount")

    trimmed = str(amount).strip()
    if not _PLAIN_DECIMAL.match(trimmed) or trimmed in ("", "."):
        raise ValueError(f"{trimmed!r} is not a plain non-negative decimal amount.")

    whole, _, fraction = trimmed.partition(".")
    if len(fraction) > decimals:
        raise ValueError(
            f"Amount {trimmed!r} has more than {decimals} decimal places, which "
            f"this asset can't represent."
        )

    raw = f"{whole or '0'}{fraction.ljust(decimals, '0')}"
    raw = re.sub(r"^0+(?=\d)", "", raw)
    if raw == "0":
        raise ValueError(f"Amount {trimmed!r} rounds to zero.")
    return raw


def from_raw_amount(raw: Union[str, int], decimals: int) -> str:
    """``'1500000'`` at 6 decimals -> ``'1.5'``.

    The inverse of :func:`to_raw_amount`, with one deliberate asymmetry: a
    value that is not a plain digit string is **returned unchanged** rather
    than raising. This is display-side, and a caller rendering a balance would
    rather show whatever the ledger said than crash a whole page over one
    unexpected field.
    """
    _reject_float(raw, "raw")

    text = str(raw)
    if not _DIGITS.match(text):
        return text

    padded = text.rjust(decimals + 1, "0")
    whole = padded[: len(padded) - decimals] or "0"
    fraction = padded[len(padded) - decimals :].rstrip("0")
    return f"{whole}.{fraction}" if fraction else whole
