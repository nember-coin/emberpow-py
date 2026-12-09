# Copyright (c) 2026 Nember developers
# Licensed under the Apache License, Version 2.0.
"""EmberPow light hash for Nember (NEMB) block headers.

light_verify(header_hash, mix_hash, nonce) returns the 32-byte final hash of
a Nember block header, the same value as the node's block hash before byte
reversal. It has the same signature as light_verify() of the Ravencoin
"kawpow" package, so ElectrumX can use it in place of that one.

Like the node's header check, it does not recompute mix_hash: that needs the
2.5 GB DAG. A light client therefore trusts the mix hash a server sends, and
the block hash it gets from here is only as good as that.
"""

from . import _pure

try:
    from ._emberpow import light_verify  # C extension
    IMPLEMENTATION = "c"
except ImportError:  # pragma: no cover - only when the extension is missing
    light_verify = _pure.light_verify
    IMPLEMENTATION = "python"

__all__ = ["light_verify", "IMPLEMENTATION"]
__version__ = "1.0.0"
