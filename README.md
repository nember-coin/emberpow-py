# emberpow

EmberPow light hash for Nember (NEMB) block headers, for Python 3.10+.
Nember: https://nember.org · algorithm: https://nember.org/docs/emberpow/

```python
import emberpow
final_hash = emberpow.light_verify(header_hash, mix_hash, nonce)  # 32 bytes
```

`light_verify()` has the same signature as the one in Ravencoin's `kawpow`
package, so ElectrumX's Ravencoin code can use it unchanged. It computes the
final hash from the header hash, the 64-bit nonce and the mix hash, like the
node's `progpow::hash_no_verify()`. EmberPow differs from KawPow here only in
the 15 Keccak padding words: `NEMBER-EMBERPOW` instead of `RAVENCOINKAWPOW`.

It does **not** recompute the mix hash: that needs the 2.5 GB DAG. A client
that uses it trusts the mix hash it is given.

## Two implementations

- `emberpow._emberpow`: C extension (used by default).
- `emberpow._pure`: slow pure-Python reference, used by the tests to check the
  C extension. With Ravencoin's words it reproduces Ravencoin's published
  KawPow vector, which checks the Keccak-f[800] code on its own.

## Tests

```sh
pip install ".[test]" && pytest
```

The tests check the 17 EmberPow vectors of the Nember node, real main-network
block headers, and the C extension against the pure-Python reference on random
inputs. `tools/test-emberpow.sh` runs them in Docker on Python 3.10 and 3.13.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
