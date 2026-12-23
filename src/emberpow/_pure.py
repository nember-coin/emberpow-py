# Copyright (c) 2026 Nember developers
# Licensed under the Apache License, Version 2.0.
"""Pure-Python EmberPow light hash.

A slow, independent reference used to cross-check the C extension. It follows
progpow::hash_no_verify() of the Nember node: two Keccak-f[800] permutations
whose free state words are filled with the 15-character constant
"NEMBER-EMBERPOW" (Ravencoin's KawPow uses "rAVENCOINKAWPOW").
"""

import struct

NEMBER_EMBERPOW = tuple(ord(c) for c in "NEMBER-EMBERPOW")
assert len(NEMBER_EMBERPOW) == 15

_MASK = 0xFFFFFFFF

_ROUND_CONSTANTS = (
    0x00000001, 0x00008082, 0x0000808A, 0x80008000, 0x0000808B, 0x80000001,
    0x80008081, 0x00008009, 0x0000008A, 0x00000088, 0x80008009, 0x8000000A,
    0x8000808B, 0x0000008B, 0x00008089, 0x00008003, 0x00008002, 0x00000080,
    0x0000800A, 0x8000000A, 0x80008081, 0x00008080,
)

# Keccak rotation offsets for lane x + 5*y, reduced to 32-bit lanes.
_RHO = tuple(r % 32 for r in (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
))


def _rol(x, s):
    s %= 32
    return ((x << s) | (x >> (32 - s))) & _MASK if s else x


def keccak_f800(state):
    """Keccak-f[800] permutation, 22 rounds, on a list of 25 uint32 lanes."""
    a = list(state)
    for rc in _ROUND_CONSTANTS:
        # theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        # rho and pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _RHO[x + 5 * y])
        # chi
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) & _MASK
             for i in range(25)]
        # iota
        a[0] ^= rc
    return a


def light_verify(header_hash, mix_hash, nonce, constant=NEMBER_EMBERPOW):
    """Return the 32-byte final hash, like the C extension's light_verify().

    constant is only for tests: with Ravencoin's KawPow words it must
    reproduce Ravencoin's published vectors.
    """
    if len(constant) != 15:
        raise ValueError("constant must have 15 words")
    if len(header_hash) != 32 or len(mix_hash) != 32:
        raise ValueError("header_hash and mix_hash must be 32 bytes")
    if not 0 <= nonce < 1 << 64:
        raise ValueError("nonce must be a 64-bit unsigned integer")

    state = list(struct.unpack("<8I", header_hash))
    state += [nonce & _MASK, nonce >> 32]
    state += constant
    seed_state = keccak_f800(state)[:8]

    state = seed_state + list(struct.unpack("<8I", mix_hash)) + list(constant[:9])
    out = keccak_f800(state)[:8]
    return struct.pack("<8I", *out)
