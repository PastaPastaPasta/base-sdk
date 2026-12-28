# Changelog

All notable changes to [`dash-pkc`](https://crates.io/crates/dash-pkc) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `BlsSchemeKind`, `BlsCtx` and `BlsSchemeSource` select Dash Core's legacy or basic BLS scheme at runtime. They need no
  feature, so wire types can carry the scheme without the `bls` backend.
- `BlsEager`, `BlsLazy`, `BlsValue` and `BlsPoint` decode BLS fields as Dash Core's `CBLSWrapper` and `CBLSLazyWrapper`
  do, under an explicit scheme source, with the aliases `BlsEager{Pk,Sig,Sk}` and `BlsLazy{Pk,Sig}`. Eager decoding
  yields a valid object, the invalid object (serialized as zeros) or Core's "malleable BLS object" error. Lazy objects
  keep Core's state changes after `get` and after serializing under another scheme. The `bls` feature now depends on
  `spin` for the lazy object's lock.
- `BlsGlobal`, with the aliases `BlsGlobal{Pk,Sig}`, keeps the wire bytes of a field Dash Core reads under its
  process-wide scheme flag. Decoding rejects only what Core rejects under either flag, and `get` resolves the object
  under an explicit `BlsCtx`.
- `BlsValue::from_set_bytes_basic` decodes as Dash Core's `SetBytes` under the basic scheme, with no round trip, as Core
  reads governance and CoinJoin signatures.
- `BlsValue::resolve` runs a legacy-decoded point's subgroup test once, keeps the outcome as `BlsPoint::Usable` or
  `BlsPoint::OffSubgroup` and returns whether the test ran. `BlsLazy::resolved` does so for a lazy field and keeps
  the outcome with the decoded object; `BlsLazy::get` leaves the field untested.

### Changed

- `BlsPublicKey::ies_encrypt`, `BlsPublicKey::ies_encrypt_multi`, `BlsSecretKey::ies_decrypt` and
  `BlsSecretKey::ies_decrypt_multi` stay, where 0.3.0-beta removes them, as the `_as` forms with the basic scheme.
  They take the BLS-IES symmetric key from the leading 32 bytes of the shared point's basic encoding under both
  schemes, so under `BlsScChia` their ciphertexts differ from 0.2.0-beta's.
- `bls::core::verify_secure_aggregated` sums the weighted keys in one multi-scalar multiplication. A check of 67 basic
  keys takes 32 M instructions instead of 73 M.
- `BlsElem::mul` reads only the 64-bit words the scalar fills.
- `bls::core::public_key` reads the generator instead of decoding it, 0.98 M instructions instead of 1.58 M.
- `bls::core::public_key_share`, `recover_signature` and `aggregate_signatures_secure` take one multi-scalar
  multiplication. A key share of 240 coefficients takes 53 M instructions instead of 220 M, a signature recovered from
  240 shares 171 M instead of 482 M. For keys this takes up to 82 KB of stack, for signatures up to 160 KB.
- `bls::core::verify_contribution_shares` weighs a batch's vectors with one multi-scalar multiplication for each
  coefficient. Eight vectors of 240 keys take 403 M instructions instead of 1,254 M. This takes up to
  82 KB of stack.
- `bls::core::BlsBatchVerifier` pairs a batch by key or by message, whichever has fewer distinct values, and checks a
  message alone without its weight if its points are in their subgroups. A batch of 32 signatures of one message takes
  35 M instructions instead of 94 M. This takes up to 160 KB of stack.
- `bls::core::aggregate_public_keys_insecure`, `aggregate_signatures_insecure` and the worker's sums add all points at
  once, at half the instructions and in up to 150 KB of stack.

## [0.3.0-beta] - 2026-11-07

### Added

- `BlsSecretKey::recover_shares` and `BlsScheme::recover_sk_shares`, recovering a master secret key from threshold
  shares by interpolation in the scalar field.
- `BlsScheme::is_canonical_pk` and `BlsScheme::is_canonical_sig`, each scheme's rule for `is_canonical::<S>()`.
- `BlsScheme::g1_bytes` and `BlsScheme::g2_bytes`, each scheme's byte layout of a point; `BlsScheme::pk_ietf_bytes`,
  the IETF compressed form of a G1 encoding in that layout, and `BlsScheme::sig_ietf_x_bytes`, the `x` of a G2
  encoding in the IETF compressed layout with the sign bit clear.
- `BlsPublicKey::ies_encrypt_as`, `BlsPublicKey::ies_encrypt_multi_as`, `BlsSecretKey::ies_decrypt_as` and
  `BlsSecretKey::ies_decrypt_multi_as`, which take the BLS-IES symmetric key from the leading 32 bytes of the shared
  point's encoding under a scheme `T` the caller names, and `BlsScheme::dh_bytes_as`, `BlsScheme::ies_seal_as` and
  `BlsScheme::ies_open_as` beneath them.

### Changed

- `BlsPkBytes::to::<BlsScChia>()` and `BlsPublicKey::<BlsScChia>::from_bytes` read `x = 0` with the sign bit set,
  (0, -2), as the reference implementation does.
- `is_canonical::<BlsScChia>()` on `BlsPkBytes` and `BlsSigBytes` accepts legacy encodings of an `x` with no point on
  the curve, as the reference implementation does; for signatures, only with the sign bit clear. `to::<BlsScChia>()`
  still refuses them, having no point to return.

### Removed

- `BlsPublicKey::ies_encrypt`, `BlsPublicKey::ies_encrypt_multi`, `BlsSecretKey::ies_decrypt`,
  `BlsSecretKey::ies_decrypt_multi`, `BlsScheme::ies_seal` and `BlsScheme::ies_open`, in favour of their `_as` forms,
  which name the encoding the BLS-IES symmetric key is read from.

## [0.2.0-beta] - 2026-10-20

### Added

- `Bls{Public,Secret}Key::negate`, `BlsSecretKey::mul_tweak`, `EcdsaPublicKey::negate` and `EcdsaSecretKey::mul_tweak`.
- `portable` feature, forwarding `blst/portable`, for binaries that run on any CPU of the target architecture.
- `to::<S>()` on `BlsPkBytes`, `BlsSkBytes`, `BlsSigBytes`, `BlsIesBlobBytes` and `BlsIesMultiBytes`, which
  validates the bytes under scheme `S` and returns the typed value.
- `EcdsaRecSigBytes::from_bytes_mask`, which accepts any header byte and masks it into a recovery id and compression
  flag.
- `ECDSA_REC_SIG_LEN`, the length of a compact recoverable signature.
- `BlsSecretKey::sign_message`, `BlsSkShare::sign_message`, `BlsPublicKey::verify_message`,
  `BlsSignature::{fast,secure}_verify_aggregates_message`, `BlsSignature::verify_aggregates_messages` and
  `BlsScheme::plaintext_msg`, taking a message of any length. The legacy scheme signs the message's SHA-256 digest.
- `is_canonical::<S>()` on `BlsPkBytes`, `BlsSigBytes` and `BlsSkBytes`, behind the `bls` feature. It rejects bytes
  that decode under scheme `S` only after masking, or not at all. Null bytes count as canonical.

### Changed

- **The minimum supported Rust version is raised from 1.85 to 1.89.**
- **`bls` requires ADX on x86_64 unless `portable` is enabled.**
- **Signing and verification methods are renamed to name their input.**
  - `BlsSecretKey::sign`, `BlsSkShare::sign`, `BlsPublicKey::verify` and
    `BlsSignature::{fast,secure}_verify_aggregates` gain a `_digest` suffix and take a 32-byte hashed message.
  - `BlsSignature::verify_aggregates` is renamed to `verify_aggregates_digests` and takes `&[[u8; 32]]`.
  - `BlsScheme::msg_ref` is renamed to `digest_msg`, and `BlsScheme::Msg` is passed by value as `Msg<'a>`.
  - `EcdsaSecretKey::sign` and `EcdsaPublicKey::verify` are renamed to `sign_digest` and `verify_digest`.
  - `EddsaSecretKey::sign` and `EddsaPublicKey::verify` are renamed to `sign_message` and `verify_message`.
- **`EcdsaSecretKey::negate` takes `&self` and returns the negated key as `Result<Self, EcdsaError>`.** It previously
  negated in place and returned `()`, and now matches the other tweaks. A call that drops the return value still
  compiles, though warned if `unused_must_use` is enabled, but would otherwise leave the key as-is. Callers must bind
  the result, e.g. `sk = sk.negate()?`.
- **`EcdsaPublicKey::verify_digest` normalizes S before verifying**, so a high-S signature verifies like its low-S
  twin. Callers refusing malleable signatures should check with `EcdsaSignature::is_low_s`.
- **`BlsPkBytes`, `BlsSkBytes`, `BlsSigBytes`, `BlsPkHash`, `BlsDhBytes`, `BlsIesBlobBytes` and `BlsIesMultiBytes` drop
  their scheme parameter.** Callers drop the type argument and define the scheme when they exercise the operational
  type with `to::<S>()`.
- **The following types serialize as raw bytes for machine-readable formats**, following changes to `dash-types` and
  `dash-num`. JSON and other human-readable formats are unaffected by this change.

  `BlsPkBytes`, `BlsSigBytes`, `BlsPkHash`, `BlsShareId`, `BlsIes{Blob,Multi}Bytes`, `BlsPublicKey`, `BlsSignature`,
  `Bls{Pk,Sig}Share`, `BlsIes{Blob,Multi}`, `EcdsaPkBytes`, `EcdsaSigBytes`, `EcdsaRecSigBytes`, `EcdsaPkHash`,
  `EcdsaPublicKey`, `EcdsaSignature`, `EcdsaRecSignature`, `EddsaPkBytes`, `EddsaSigBytes`, `EddsaPkHash`,
  `EddsaPublicKey`, `EddsaSignature`.
- **The `serde` feature no longer implies `codec`.** `BlsIes{Blob,Multi}` and `BlsIes{Blob,Multi}Bytes` serialize as
  their wire image and implement `Serialize` and `Deserialize` only with `serde` and `codec` enabled, serving as the exception.

  - Callers that relied on `serde`
    to enable `codec` must enable it explicitly.
- Decoding `BlsIes{Blob,Multi}Bytes` (and by extension `BlsIes{Blob,Multi}`), enforces limits on lengths and counts.
  - A ciphertext length, blob count or blob length above `MAX_SER_SIZE` is rejected even when enough bytes remain.
  - A value past the remaining input is reported as `DecodeError::Eof`.
  - `BlsIesMultiBytes` rejects more than `MAX_IES_RECIPIENTS` ciphertexts.
- `BlsScheme::sk_to_bytes` returns `Zeroizing<[u8; 32]>` instead of a bare array. Code that binds the result as
  `[u8; 32]` must dereference it.
- `EcdsaRecSigBytes::from_raw` is renamed to `from_bytes`.

## [0.1.0-beta] - 2026-09-15

- Initial release.

[unreleased]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.3.0-beta...HEAD
[0.3.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.2.0-beta...dash-pkc-0.3.0-beta
[0.2.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.1.0-beta...dash-pkc-0.2.0-beta
[0.1.0-beta]: https://github.com/dashpay/base-sdk/releases/tag/dash-pkc-0.1.0-beta
