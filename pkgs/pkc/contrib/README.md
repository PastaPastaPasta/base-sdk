> [!NOTE]
>
> In order to run the test suite for this crate, submodules need to be initialised from the repository root. Use
> `git submodule update --init --recursive --depth 1` to initialise an existing clone. On Windows, `core.symlinks` must
> be enabled to ensure expected behaviour, see [guidance](https://gitforwindows.org/symbolic-links.html) for more
> information.

The corpora in `pkgs/pkc/corpus` hold values a third party produced, either a reference implementation release, a
published test suite, or SageMath over the derivation of bells.

| Corpus | Generator | Dash Core | dashj | ELIP-0222 | NIST | SageMath | Wycheproof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `aes_cbc_pkcs5.json5` | _Not applicable_ | | | | | | ✅ |
| `bls12_aggregate.json5` | `gen_aggregate.cpp` | ✅ | | | | | |
| `bls12_envelope.json5` | `gen_envelope.cpp` | ✅ | | | | | |
| `bls12_hash.json5` | `gen_hash.cpp` | ✅ | | | | | |
| `bls12_keygen.json5` | `gen_keygen.cpp` | ✅ | | | | | |
| `bls12_llmq_100.json5` | `gen_llmq_100.cpp` | ✅ | | | | | |
| `bls12_read.json5` | `gen_read.cpp` | ✅ | | | | | |
| `bls12_secure_aggregate.json5` | `gen_secure_aggregate.cpp` | ✅ | | | | | |
| `bls12_serialize.json5` | `gen_serialize.cpp` | ✅ | | | | | |
| `bls12_sign.json5` | `gen_sign.cpp` | ✅ | | | | | |
| `bls12_threshold.json5` | `gen_threshold.cpp` | ✅ | | | | | |
| `bls24_aggregate.json5` | `regen_bls24.py` | | | | | ✅ | |
| `bls24_sign.json5` | `regen_bls24.py` | | | | | ✅ | |
| `bls24_threshold.json5` | `regen_bls24.py` | | | | | ✅ | |
| `ecdh_secp256k1.json5` | _Not applicable_ | | | | | | ✅ |
| `ecdsa_envelope.json5` | _Not applicable_ | | ✅ | | | | |
| `hke_elip0222.json5` | _Not applicable_ | | | ✅ | | | |
| `hke_envelope.json5` | `regen_hke.py` | | | ✅ | | | |
| `mldsa_65_sign_seed.json5` | _Not applicable_ | | | | | | ✅ |
| `mldsa_65_verify.json5` | _Not applicable_ | | | | | | ✅ |
| `mlkem_768.json5` | _Not applicable_ | | | | | | ✅ |
| `mlkem_768_encaps.json5` | _Not applicable_ | | | | | | ✅ |
| `mlkem_768_keygen_seed.json5` | _Not applicable_ | | | | | | ✅ |
| `slhdsa_sha2_128s_keygen.json5` | `regen_acvp.py` | | | | ✅ | | |
| `slhdsa_sha2_128s_sign.json5` | `regen_acvp.py` | | | | ✅ | | |
| `slhdsa_sha2_128s_verify.json5` | `regen_acvp.py` | | | | ✅ | | |

The programs here write the BLS12 corpora from libraries used by the release implementation. Each program prints its
corpus on stdout.

`bls12_llmq_100.json5`'s `member_pks` and `member_sig` values are fixed inputs derived from a LLMQ session conducted on
regtest, which the program checks against the commitment hash it computes.

`bls12_hash.json5` repeats the legacy map's hashing and reduction steps with `relic`, which the library does not expose.
It then runs the map's own encoding and cofactor steps on the field elements it writes, and stops unless they give the
library's point. That ties every value but the order of the two pairs of tags, which the sum of their encodings do not
show.

`bls12_read.json5` records how the library reads key and signature bytes under each scheme, as `gen_read.cpp` describes.

`bls12_envelope.json5` records envelopes keyed by each encoding of the shared point. The release's ephemeral-static
encryption keys each envelope with the point's basic encoding, so `gen_envelope.cpp` builds the envelopes keyed by its
legacy encoding from the release's key exchange, serialization and AES, which reproduce the release's envelopes under
the basic encoding.

The static-static vectors in `ecdsa_envelope.json5` come from dashj's `KeyCrypterECDHTest`. As it is embedded in source,
they required transcription in order to be consumed here.

`hke_envelope.json5` seals a plaintext under the `K` of each valid vector in `hke_elip0222.json5`. `regen_hke.py`
encapsulates each vector again with ELIP-0222's reference implementation, then seals with the pure-Python HKDF-SHA256 and
AES-256-GCM of [tlslite-ng](https://github.com/tlsfuzzer/tlslite-ng).

The BLS24 corpora sign, deal shares and aggregate the inputs of `pkgs/bells/corpus` under SageMath, over the curve of
bells' `gen_sage.py`, the reference code of RFC 9380 that it hashes by and the Miller loop of snark-2-chains that it
pairs by. `pkgs/bells/contrib/README.md` describes how they key their rows.

The SLH-DSA corpora hold the SLH-DSA-SHA2-128s test groups of NIST's ACVP-Server, as the published files cover every
parameter set are heavy to read and process. `regen_acvp.py` writes them from the commit pinned by the
`third_party/acvp-server` submodule.

## Regenerating

`regen.py` requires the following dependencies, they are provided in the `full` development shell but must be obtained
manually if attempting to run the script outside said environment

* Python 3.11.4 or later
* Git
* CMake
* C11 and C++20 compilers
* Boost
* GNU Multi Precision library

It extracts the release's `src` into `target/bls-corpus` and applies two patches: one restores the relic CMake
configuration template the release leaves out, and one gives two steps of the legacy map external linkage for
`gen_hash.cpp`. It builds the library and the programs there with CMake. The build is kept for later runs with the same
compilers, flags, generator and patches. Nothing is written unless every program succeeds.

```bash
pkgs/pkc/contrib/regen.py
```

To write a corpus, or to target the output to another directory, see below

```bash
pkgs/pkc/contrib/regen.py --program keygen --corpus /tmp/bls
```

`regen_acvp.py` requires Python 3.11.4 or later and Git. It fetches the pinned commit at depth one without blobs and
checks out only files it needs. Nothing is written unless each file holds exactly one matching test group.

```bash
pkgs/pkc/contrib/regen_acvp.py
```

`regen_hke.py` requires Python 3.11.4 or later, Git, and the `corpora` extra of `pyproject.toml`. It fetches
the pinned ELIP revision. Nothing is written unless every vector's capsule and `K` match the published values.

```bash
pkgs/pkc/contrib/regen_hke.py
```

`regen_bls24.py` requires Python 3.11.4 or later, Git, and the `corpora` extra of `pyproject.toml`. It fetches the
pinned reference code of RFC 9380 and snark-2-chains, and reads the constants and the inputs of bells. Nothing is
written unless every corpus is computed.

```bash
pkgs/pkc/contrib/regen_bls24.py
```

To write the corpora from another release, check the submodule out, then fetch and check out the release's tag and stage
it, updates to the script may be required if it rejects other checkouts.
