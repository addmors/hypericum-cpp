# Hypericum C++20: six parameter sets

Select the parameter set in C++, not in CMake. Include `hypericum.hpp`:

```cpp
using Scheme = hypericum::Hypericum<hypericum::Mode::b_256_64>;
const auto keys = Scheme::generate_keypair();
const std::array<hypericum::Byte, 3> message{'a', 'b', 'c'};
const auto signature = Scheme::sign(message, keys.secret_key);
const bool valid = signature && Scheme::verify(message, *signature, keys.public_key);
```

All six specializations can coexist in one executable. Each exposes `Signature`
(`std::array` with a compile-time size), `PublicKey`, `SecretKey`, `KeyPair`,
`params`, `signature_bytes`, seeded/OS-random `generate_keypair`, `sign`, `verify`,
`sign_attached` and `open_signed`. The non-template functions remain the legacy
`b_256_64` API. The demo selects its mode with a single `using Scheme = ...`.

| Mode | Total height | Layers | XMSS height | FORS height | Revealed FORS trees | Signature bytes |
|---|---:|---:|---:|---:|---:|---:|
| `b_128_20` | 20 | 5 | 4 | 9 | 17 | 16376 |
| `b_256_20` | 21 | 7 | 3 | 10 | 35 | 27392 |
| `b_256_64` | 66 | 22 | 3 | 9 | 37 | 59132 |
| `m_128_20` | 20 | 2 | 10 | 11 | 13 | 9772 |
| `m_256_20` | 26 | 2 | 13 | 18 | 14 | 13484 |
| `m_256_64` | 68 | 4 | 17 | 18 | 14 | 18932 |

Keys remain 64/128 bytes in every mode. Raw keys/signatures do **not** contain a
mode identifier: store the chosen mode alongside them in your application and
always verify with that same mode. Do not infer a mode from key length.

The parameterized signer accumulates FORS/XMSS roots while constructing paths;
it does not parse freshly serialized signatures. WOTS public-key recovery uses
the structured signature and hashes only the remaining chain steps.

## Mode validation

`hypericum_mode_tests` checks sizes, all constrained digest bits, every digest
address bit and malformed lengths for all six modes, and compiles every API.
Pass a mode name for full key generation, signing, verification and tamper tests:

```powershell
build-modes/Release/hypericum_mode_tests.exe m_128_20
```

The three `b` roundtrips are registered with CTest by default. With reference
cross-checking enabled, the additional `crosscheck_b_128_20` and
`crosscheck_b_256_20` tests compare keys and every signature byte with separately
compiled, unmodified C references and verify both directions. `b_256_64` is
also compared against the legacy API, whose full reference suite is retained.

**Performance/validation limit:** the two `m_256` modes have millions of FORS
leaves, and `m_256_64` has 131072 WOTS keys per XMSS tree. They are implemented
and compiled, but full roundtrips are not part of the default suite and must not
be assumed validated merely because the structural tests pass. Enable
`-DHYPERICUM_EXPENSIVE_TESTS=ON` to register all three `m` roundtrips (up to 24 hours
per test). This CMake option controls tests only, never available modes.

The implementation remains experimental, unaudited, not constant-time and
without guaranteed secret erasure. Do not use it for production secrets.

---

## Historical full-implementation notes (b_256_64)

The stage-1 notes below are historical. The implementation now includes **full
Hypericum b_256_64**: FORS+C, XMSS (height 3), XMSSMT (22 layers, total height 66),
full ADRS, deterministic detached/attached signing and strict verification.

## Current API

Public header: `src/hypericum.hpp` (`namespace hypericum`).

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

`tests/full_tests.cpp` tests three distinct fixed seed triples and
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
ctest --test-dir build -C Release -R hypericum_full_tests -V
```

Full tests are labeled `full;slow`; Release can take several minutes with the
small, bitwise Streebog implementation. Use `-LE slow` for the fast hash/WOTS suite.
These historical full-suite results concern the legacy `b_256_64` API;
see the mode validation section above for the parameterized API.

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

Run from the repository root:

```powershell
git submodule update --init --recursive
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

By default tests compile the original C sources from the Git submodule
`third_party/hypericum_tc26` into an isolated reference library. The submodule
pins the reference to a specific commit; no original files are modified. The
production `hypericum` library never links the reference.

Clone with the reference included:

```powershell
git clone --recurse-submodules <repository-url>
cd <repository-directory>
```

For an existing clone, initialize the reference before configuring CMake:

```powershell
git submodule update --init --recursive
```

Run that command again after pulling changes that update the reference commit.
To use a separate reference checkout, pass
`-DHYPERICUM_REFERENCE_DIR=/path/to/hypericum_tc26`. Existing build directories
retain their cached path; set `-DHYPERICUM_REFERENCE_DIR=third_party/hypericum_tc26`
when reconfiguring from the repository root, or use a fresh build directory.

For a completely standalone build without C-reference comparisons:

```powershell
cmake -S . -B build-standalone -DHYPERICUM_CROSSCHECK=OFF
cmake --build build-standalone --config Release --parallel
ctest --test-dir build-standalone -C Release --output-on-failure
```

## Components

- `src/streebog/`: byte-oriented 256/512-bit Streebog, explicit
  S/P/L transforms, 12 rounds, no SIMD or large precalculated tables.
  Streaming `update`; finalization copies state and can be repeated.
  `digest()` returns the full internal 64-byte final state; for a conventional
  256-bit digest use `digest256()` on a 256-bit context.
- `src/adrs.hpp`: 28-byte, big-endian ADRS-lite. Only WOTS hash,
  WOTS public key, message selection and WOTS key generation types are exposed;
  layer, tree and keypair fields are fixed at zero. Suffix behavior preserves
  reference serialization, including ignored fields for non-chain types.
- `src/hash.hpp`: F, T_l, PRF and H_select.
- `src/wotsc.hpp`: 64 chains of length 15; high-nibble-first digits;
  checksum sum 480; salt counter encoded big-endian. Signature is 2048 bytes
  of elements followed by 4 bytes of salt. Search exhaustion returns nullopt
  (unlike the C reference, which incorrectly returns success).
- `tools/refbuild/`: test-only C reference bridge and
  `reference_vectors` executable printing known hashes.
- `tools/transcribe_constants.py`: optional development helper to
  transcribe public standard constants; not required for building. Constants
  are committed in `src/streebog/constants.hpp`.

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

The C reference remains under its original licensing and is compiled from the
pinned submodule only for optional tests. No reference algorithm source is
copied into the new library; the constants are public standard parameters.
