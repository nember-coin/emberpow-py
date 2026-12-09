# Copyright (c) 2026 Nember developers
# Licensed under the Apache License, Version 2.0.
import hashlib
import json
import os
import random
import struct

import pytest

import emberpow
from emberpow import _pure

HERE = os.path.dirname(__file__)


def load(name):
    with open(os.path.join(HERE, name)) as f:
        return json.load(f)


VECTORS = load("emberpow_vectors.json")
HEADERS = load("mainnet_headers.json")["headers"]
IMPLEMENTATIONS = {"pure": _pure.light_verify, "default": emberpow.light_verify}


def test_vector_count():
    # The node has 17 EmberPow vectors: 13 Ravencoin inputs and 4 Nember ones.
    assert len(VECTORS) == 17


@pytest.mark.parametrize("impl", IMPLEMENTATIONS)
@pytest.mark.parametrize("v", VECTORS, ids=lambda v: str(v["block_number"]))
def test_node_vectors(impl, v):
    got = IMPLEMENTATIONS[impl](bytes.fromhex(v["header_hash"]), bytes.fromhex(v["mix_hash"]),
                                int(v["nonce"], 16))
    assert got.hex() == v["final_hash"]


def test_extension_is_used():
    # Release builds must use the C extension; set EMBERPOW_ALLOW_PURE=1 to
    # run the tests where it cannot be built.
    if os.environ.get("EMBERPOW_ALLOW_PURE") != "1":
        assert emberpow.IMPLEMENTATION == "c"


def test_c_matches_pure_on_random_inputs():
    rng = random.Random(20261202)
    for _ in range(300):
        h, m = rng.randbytes(32), rng.randbytes(32)
        n = rng.getrandbits(64)
        assert emberpow.light_verify(h, m, n) == _pure.light_verify(h, m, n)
    for n in (0, 1, 2**32 - 1, 2**32, 2**64 - 1):
        assert emberpow.light_verify(bytes(32), bytes(32), n) == _pure.light_verify(bytes(32), bytes(32), n)


# Ravencoin's KawPow words as in its progpow.cpp (the first one is 0x72, "r").
RAVENCOIN_KAWPOW = (0x72,) + tuple(map(ord, "AVENCOINKAWPOW"))
# First Ravencoin KawPow vector (cpp-kawpow test/unittests/progpow_test_vectors.hpp).
RVN_VECTOR = dict(header_hash="00" * 32, nonce=0,
                  mix_hash="6e97b47b134fda0c7888802988e1a373affeb28bcd813b6e9a0fc669c935d03a",
                  final_hash="e601a7257a70dc48fccc97a7330d704d776047623b92883d77111fb36870f3d1")


def test_reference_reproduces_ravencoin_vector():
    # Proves the pure-Python Keccak-f[800] is right independently of our own vectors.
    v = RVN_VECTOR
    got = _pure.light_verify(bytes.fromhex(v["header_hash"]), bytes.fromhex(v["mix_hash"]), v["nonce"],
                             constant=RAVENCOIN_KAWPOW)
    assert got.hex() == v["final_hash"]


def test_nember_constant_changes_the_hash():
    v = RVN_VECTOR
    args = (bytes.fromhex(v["header_hash"]), bytes.fromhex(v["mix_hash"]), v["nonce"])
    assert emberpow.light_verify(*args).hex() != v["final_hash"]
    assert _pure.NEMBER_EMBERPOW == tuple(map(ord, "NEMBER-EMBERPOW"))


def block_hash(header):
    """Block hash of a 120-byte EmberPow header in display order.

    Same steps as ElectrumX's Ravencoin.header_hash_rev(): the header hash is
    SHA256d of the first 80 bytes (nHeight replaces the nonce), the result of
    light_verify() is the block hash in display (big-endian) order.
    """
    def rev(b):
        return bytes(reversed(b))
    nonce = struct.unpack_from("<Q", header, 80)[0]
    mix_hash = rev(header[88:120])
    header_hash = rev(hashlib.sha256(hashlib.sha256(header[:80]).digest()).digest())
    return emberpow.light_verify(header_hash, mix_hash, nonce).hex()


@pytest.mark.parametrize("row", [r for r in HEADERS if r["height"] > 0], ids=lambda r: str(r["height"]))
def test_mainnet_block_hashes(row):
    header = bytes.fromhex(row["header"])
    assert len(header) == 120
    assert struct.unpack_from("<I", header, 0)[0] == 0x20000000  # assets off: plain version bits
    assert struct.unpack_from("<I", header, 76)[0] == row["height"]  # nHeight
    assert block_hash(header) == row["hash"]


def test_genesis_is_80_byte_x16r_header():
    genesis = next(r for r in HEADERS if r["height"] == 0)
    assert len(bytes.fromhex(genesis["header"])) == 80
    assert genesis["hash"] == "00000010b16f7627ed7a7f1459fbffb84426f4aa49f04950940e400309fa2aa1"


@pytest.mark.parametrize("impl", IMPLEMENTATIONS)
def test_bad_input(impl):
    f = IMPLEMENTATIONS[impl]
    with pytest.raises((ValueError, TypeError)):
        f(bytes(31), bytes(32), 0)
    with pytest.raises((ValueError, TypeError)):
        f(bytes(32), bytes(33), 0)
    with pytest.raises((ValueError, OverflowError)):
        f(bytes(32), bytes(32), -1)
    with pytest.raises((ValueError, OverflowError)):
        f(bytes(32), bytes(32), 2**64)
