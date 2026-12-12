"""L1 destination validation, run by ``send()`` before anything is looked up,
signed or sent. See https://docs.varnir.site/sdk/core-contract section 5.2.

One rule per address family, chosen by the NETWORK's registry family:

* ``evm``     ``0x`` + 40 hex. A mixed-case address must carry a valid EIP-55
  checksum; all-lower or all-upper carries none and is accepted.
* ``tron``    a base58check T-address (21 bytes, version byte ``0x41``).
* ``bitcoin`` btc-core's rules for the network (:mod:`varnir.bitcoin`).

Any other family FAILS CLOSED: it is refused, naming the family. Pinned by ``tests/vectors/addresses.json``,
generated from the TypeScript reference. Keccak-256 (EIP-55 uses the original
Keccak padding, not NIST SHA-3, which :mod:`hashlib` does not offer) is a hash
function, not signing: it is written out here because no standard library has it.
"""

from __future__ import annotations

import re
from typing import Optional

from .bitcoin import _base58check_decode, decode_btc_address
from .errors import VarnirError, VarnirErrorCode
from .networks import registry_entry

__all__ = ["l1_address_problem", "is_valid_l1_address", "assert_valid_l1_address"]

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(a: list) -> list:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Original-padding Keccak-256 (Ethereum's), not NIST SHA3-256."""
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            state[i % 5][i // 5] ^= int.from_bytes(block[8 * i : 8 * i + 8], "little")
        state = _keccak_f(state)
    out = b""
    for i in range(4):
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return out


_EVM = re.compile(r"0x[0-9a-fA-F]{40}")


def _evm_checksum_ok(address: str) -> bool:
    body = address[2:]
    if body == body.lower() or body == body.upper():
        return True
    lower = body.lower()
    digest = keccak256(lower.encode("ascii")).hex()
    expected = "".join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(lower))
    return expected == body


def _tron_ok(address: str) -> bool:
    try:
        payload = _base58check_decode(address)
    except VarnirError:
        return False
    return len(payload) == 21 and payload[0] == 0x41 and len(address) == 34


def l1_address_problem(network: str, address: str) -> Optional[str]:
    """Why ``address`` is not a valid destination on ``network`` (any registry
    code or alias, enabled or not), or ``None`` when it is. Pure."""
    entry = registry_entry(network)
    if entry is None:
        raise KeyError(f"unknown network {network!r}")
    if not isinstance(address, str) or address == "":
        return "the address is empty"
    family = entry["family"]
    if family == "evm":
        if not _EVM.fullmatch(address):
            return f"{address} is not an EVM address (0x and 40 hex characters) for {entry['canonical']}"
        return None if _evm_checksum_ok(address) else f"{address} fails its EIP-55 checksum"
    if family == "tron":
        return None if _tron_ok(address) else (
            f"{address} is not a valid Tron address (base58check, starts with T) for {entry['canonical']}"
        )
    if family == "bitcoin":
        try:
            decode_btc_address(entry["canonical"], address)
            return None
        except VarnirError as e:
            return f"{address} is not a valid Bitcoin address for {entry['canonical']}: {e.message}"
    return f"{entry['canonical']} is in the '{family}' address family, which has no destination rules; refusing rather than send unchecked"


def is_valid_l1_address(network: str, address: str) -> bool:
    return l1_address_problem(network, address) is None


def assert_valid_l1_address(network: str, address: str) -> None:
    """Raise ``VarnirError(VALIDATION)`` naming the problem; return when valid."""
    problem = l1_address_problem(network, address)
    if problem is not None:
        raise VarnirError(VarnirErrorCode.VALIDATION, problem)
