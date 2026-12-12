"""Bitcoin address validation: bech32/bech32m and base58check.

A port of the btc-core package's ``address.ts`` (``decodeAddress`` /
``normaliseBtcAddress``), pinned by ``tests/vectors/bitcoin.json`` which is
generated FROM btc-core. See https://docs.varnir.site/sdk/core-contract section 5.1.

We pay P2PKH, P2SH, P2WPKH, P2WSH and P2TR. Witness versions 2-16, and v1
programs that are not 32 bytes, are refused (fail closed). An address for
another Bitcoin network (mainnet on testnet, or the reverse) is refused too.
Bech32 is returned lower-case; base58 keeps the one form it has.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Tuple

from .errors import VarnirError, VarnirErrorCode

__all__ = ["BtcAddress", "decode_btc_address", "normalise_btc_address", "is_valid_btc_address"]

# code -> (bech32 hrp, p2pkh version byte, p2sh version byte); btc-core's BTC_NETWORKS.
_NETWORKS = {
    "btc": ("bc", 0x00, 0x05),
    "btc-testnet4": ("tb", 0x6F, 0xC4),
    "btc-signet": ("tb", 0x6F, 0xC4),
    "btc-regtest": ("bcrt", 0x6F, 0xC4),
}

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32, _BECH32M = 1, 0x2BC830A3
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


@dataclass(frozen=True)
class BtcAddress:
    #: ``p2pkh``, ``p2sh``, ``p2wpkh``, ``p2wsh`` or ``p2tr``.
    type: str
    #: The hash or witness program the address commits to.
    hash: bytes
    #: The canonical string form.
    address: str


def _bad(message: str) -> VarnirError:
    return VarnirError(VarnirErrorCode.VALIDATION, message)


def _polymod(values: List[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GENERATOR[i]
    return chk


def _hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_decode(s: str) -> Tuple[str, List[int], int]:
    if len(s) > 90:
        raise _bad("Bech32 string too long")
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise _bad("Bech32 character out of range")
    if s.lower() != s and s.upper() != s:
        raise _bad("Bech32 mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1:
        raise _bad("Bech32 missing or empty human-readable part")
    if pos + 7 > len(s):
        raise _bad("Bech32 checksum too short")
    hrp = s[:pos]
    data = []
    for ch in s[pos + 1 :]:
        d = _CHARSET.find(ch)
        if d == -1:
            raise _bad("Bech32 invalid data character")
        data.append(d)
    check = _polymod(_hrp_expand(hrp) + data)
    if check not in (_BECH32, _BECH32M):
        raise _bad("Bech32 invalid checksum")
    return hrp, data[:-6], check


def _convert_bits_5_to_8(data: List[int]) -> bytes:
    acc, bits, out = 0, 0, []
    for value in data:
        acc = (acc << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
        acc &= (1 << bits) - 1
    if bits >= 5 or acc != 0:
        raise _bad("Invalid padding")
    return bytes(out)


def _decode_segwit(expected_hrp: str, addr: str) -> Tuple[int, bytes]:
    hrp, data, const = _bech32_decode(addr)
    if hrp != expected_hrp:
        raise _bad("Wrong network prefix")
    if len(data) < 1:
        raise _bad("Empty data section")
    version = data[0]
    if version > 16:
        raise _bad("Invalid witness version")
    program = _convert_bits_5_to_8(data[1:])
    if len(program) < 2 or len(program) > 40:
        raise _bad("Invalid program length")
    if version == 0 and len(program) not in (20, 32):
        raise _bad("Invalid program length for witness version 0")
    if (version == 0) != (const == _BECH32):
        raise _bad("Witness v0 must use bech32" if version == 0 else "Witness v1+ must use bech32m")
    return version, program


def _base58check_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        d = _B58.find(ch)
        if d == -1:
            raise _bad("Invalid base58 character")
        n = n * 58 + d
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    zeros = len(s) - len(s.lstrip("1"))
    raw = b"\x00" * zeros + body
    if len(raw) < 5:
        raise _bad("base58check too short")
    payload, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != check:
        raise _bad("Invalid base58check checksum")
    return payload


def decode_btc_address(network: str, address: str) -> BtcAddress:
    """Decode an address for one network, or raise ``VarnirError(VALIDATION)``.

    ``network`` is ``'btc'``, ``'btc-testnet4'``, ``'btc-signet'`` or ``'btc-regtest'``; any other
    code is refused rather than guessed.
    """
    params = _NETWORKS.get(network) if isinstance(network, str) else None
    if params is None:
        raise _bad(f"Unknown Bitcoin network: {network}")
    hrp, p2pkh, p2sh = params
    if not isinstance(address, str) or address == "":
        raise _bad("Empty address")
    if address.strip() != address:
        raise _bad("Address has surrounding whitespace")
    if address.lower().startswith(hrp + "1"):
        version, program = _decode_segwit(hrp, address)
        canonical = address.lower()
        if version == 0:
            return BtcAddress("p2wpkh" if len(program) == 20 else "p2wsh", program, canonical)
        if version == 1 and len(program) == 32:
            return BtcAddress("p2tr", program, canonical)
        raise _bad(f"Unsupported witness version {version}")
    try:
        payload = _base58check_decode(address)
    except VarnirError:
        raise _bad("Not a valid Bitcoin address for this network") from None
    if len(payload) != 21:
        raise _bad("Invalid base58 address length")
    if payload[0] == p2pkh:
        return BtcAddress("p2pkh", payload[1:], address)
    if payload[0] == p2sh:
        return BtcAddress("p2sh", payload[1:], address)
    raise _bad("Address is for a different network")


def normalise_btc_address(network: str, address: str) -> str:
    """The canonical form of a valid address. Raises exactly when :func:`decode_btc_address` does."""
    return decode_btc_address(network, address).address


def is_valid_btc_address(network: str, address: str) -> bool:
    try:
        decode_btc_address(network, address)
        return True
    except VarnirError:
        return False
