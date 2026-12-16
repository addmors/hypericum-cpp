# Full Hypericum implementation (stage 2 update)

The stage-1 notes below are historical. The implementation now includes **full
Hypericum b_256_64**: FORS+C, XMSS (height 3), XMSSMT (22 layers, total height 66),
full ADRS, deterministic detached/attached signing and strict verification.

## Current API

Public header: `E:/hyper-2/src/hypericum.hpp` (`namespace hypericum`).

- `generate_keypair()` uses the OS cryptographic RNG (MSVC `rand_s` on Windows,
  `/dev/urandom` on Unix) and throws on entropy failure.
- `generate_keypair(secret_seed, secret_prf, public_seed)` takes three independent
  32-byte seeds for reproducible key derivation. Never use predictable seeds
  outside tests. This is seed derivation, not a copy of the reference DRBG.
- `sign(message, secret_key)` returns an optional detached signature. It uses the
  reference deterministic PRF-message constant, not fresh per-signature randomness.
- `verify(message, signature, public_key)` returns false for invalid content or
  incorrect input sizes. Errors from WOTS verification propagate through XMSS.
- `sign_attached(message, secret_key)` returns `signature || message`.
- `open_signed(signed_message, public_key)` returns the message only after successful
  verification; short inputs are safely rejected.

Sizes: public key **64**, secret key **128**, detached signature **59132** bytes.
Secret layout: `SK.seed || SK.prf || PK.seed || PK.root`.
Signature layout: `R (32) || salt (4) || FORS+C (11840) || XMSSMT (47256)`.
Malformed signing-key length or an excessive iteration limit throws
`std::invalid_argument`; salt-search failure returns `std::nullopt`.

## Full signature cross-tests

`E:/hyper-2/tests/full_tests.cpp` tests three distinct fixed seed triples and
messages of 0, 33 and 1025 bytes. With cross-check enabled it verifies:

1. Exact public and secret key equality.
2. C++ signs, original C verifies.
3. Original C signs, C++ verifies.
4. Exact equality of **all 59132 signature bytes**.
5. Corruption of R, global salt, FORS secret/authentication path, WOTS element/salt,
   XMSS authentication path and the final signature byte is rejected by C++.
6. Wrong messages/keys, truncated/extended signatures, malformed key sizes,
   attached-message handling, deterministic re-signing and zero search budget.
7. All eight address types at nonzero layer/tree/keypair values.

The C reference is compiled unmodified. Only its RNG dependency is replaced in
the test bridge with a bounded, deterministic provider of the three specified
key seeds. That provider is test-only and never linked into `hypericum`.
Signing uses the original C signing function with no RNG substitution involved.

Run everything with the commands below. Run just the full suite with:

```powershell
ctest --test-dir E:/hyper-2/build -C Release -R hypericum_full_tests -V
```

Full tests are labeled `full;slow`; Release can take several minutes with the
small, bitwise Streebog implementation. Use `-LE slow` for the fast hash/WOTS suite.
Only `b_256_64` is implemented; no claim is made for other parameter sets.

**Security:** still experimental, unaudited, not constant-time, and without
reliable erasure of secret copies. Full Hypericum is stateless; the one-time-use
restriction below applies to direct WOTS-C use, not to the full signing API.
Full ADRS now distinguishes layer/tree/keypair. Callers must supply valid generated
secret keys; imported keys are size-checked but their embedded root is not
recomputed on every signature. No production-readiness or certification is claimed.

---

## Historical stage-1 notes (superseded where noted above)


# Hypericum C++: stage 1

Independent C++20 implementation of Streebog and WOTS-C for the TC26
Hypericum `b_256_64` parameter set. This is **not yet the full Hypericum scheme**:
FORS+C, XMSS, XMSSMT, key management and the complete signing API are not implemented.

## Build and test (PowerShell, Visual Studio 2022)

```powershell
cmake -S E:/hyper-2 -B E:/hyper-2/build -G "Visual Studio 17 2022" -A x64
cmake --build E:/hyper-2/build --config Release --parallel
ctest --test-dir E:/hyper-2/build -C Release --output-on-failure
```

By default tests compile the original C sources from `E:/hypericum_tc26` into
an isolated reference library; no original files are modified. Override with
`-DHYPERICUM_REFERENCE_DIR=...`. The production `hypericum` library never links
the reference. For a completely standalone build:

```powershell
cmake -S E:/hyper-2 -B E:/hyper-2/build-standalone -DHYPERICUM_CROSSCHECK=OFF
cmake --build E:/hyper-2/build-standalone --config Release --parallel
ctest --test-dir E:/hyper-2/build-standalone -C Release --output-on-failure
```

## Components

- `E:/hyper-2/src/streebog/`: byte-oriented 256/512-bit Streebog, explicit
  S/P/L transforms, 12 rounds, no SIMD or large precalculated tables.
  Streaming `update`; finalization copies state and can be repeated.
  `digest()` returns the full internal 64-byte final state; for a conventional
  256-bit digest use `digest256()` on a 256-bit context.
- `E:/hyper-2/src/adrs.hpp`: 28-byte, big-endian ADRS-lite. Only WOTS hash,
  WOTS public key, message selection and WOTS key generation types are exposed;
  layer, tree and keypair fields are fixed at zero. Suffix behavior preserves
  reference serialization, including ignored fields for non-chain types.
- `E:/hyper-2/src/hash.hpp`: F, T_l, PRF and H_select.
- `E:/hyper-2/src/wotsc.hpp`: 64 chains of length 15; high-nibble-first digits;
  checksum sum 480; salt counter encoded big-endian. Signature is 2048 bytes
  of elements followed by 4 bytes of salt. Search exhaustion returns nullopt
  (unlike the C reference, which incorrectly returns success).
- `E:/hyper-2/tools/refbuild/`: test-only C reference bridge and
  `reference_vectors` executable printing known hashes.
- `E:/hyper-2/tools/transcribe_constants.py`: optional development helper to
  transcribe public standard constants; not required for building. Constants
  are committed in `E:/hyper-2/src/streebog/constants.hpp`.

Byte-stream inputs/outputs are in the reference implementation's order.
RFC 6986 displays bit vectors in the opposite byte order; tests reverse the
RFC message/vector notation explicitly.

## Validation

The tests cover both RFC 6986 examples in both modes, boundary lengths from
0 through 4097 bytes, bytewise streaming, repeat finalization, ADRS serialization,
F/T_l/PRF/H_select, three fixed-seed WOTS-C cases, all 64 secret elements,
complete signature bytes, public-key recovery, tampered signatures/salts/messages,
wrong keys/seeds, malformed signature sizes and salt-search failure.

## Security limitations

**Experimental, not audited and not production-ready.** A WOTS-C key is one-time:
never sign different messages with the same secret seed and key identity.
Because this stage fixes all key identity fields at zero, using the same seed
pair again reuses the same key; the API does not enforce one-time usage.
Seeds must come from a suitable external cryptographic RNG; no RNG is supplied.
Inputs to WOTS signing are fixed 32-byte message digests, not arbitrary messages.
The implementation is not constant-time (S-box lookups, bit-dependent L transform,
chain lengths and salt search), and does not guarantee erasure of secret copies.
ADRS-lite must be extended before integration into multi-key trees.

The C reference remains under its original licensing and is compiled from its
original location only for optional tests. No reference algorithm source is
copied into the new library; the constants are public standard parameters.
