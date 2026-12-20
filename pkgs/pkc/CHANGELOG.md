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

## [0.4.0-beta] - 2026-12-18

### Added

- `Bls24SecretKey::dh_exchange`, emitting a `dh::Bls24Shared`, which holds the compressed shared point at
  `dh::BLS24_SHARED_LEN` length.
- `Bls24PublicKey::encrypt_es_aes256gcm_hkdfsha256`, `Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256`,
  `Bls24SecretKey::decrypt_es_aes256gcm_hkdfsha256` and `Bls24SecretKey::decrypt_multi_es_aes256gcm_hkdfsha256`,
  ephemeral-static encryption under AES-256-GCM keyed by HKDF-SHA256, into `dh::Bls24EsEnvelope` and
  `dh::Bls24EsMultiEnvelope`, their byte types `dh::Bls24EsEnvelopeBytes` and `dh::Bls24EsMultiEnvelopeBytes`, the tag
  length `dh::BLS24_TAG_LEN`, the recipient bound `dh::BLS24_MAX_MULTI_RECIPIENTS` and the encoded size bound
  `dh::BLS24_MAX_ENVELOPE_LEN`.
- `BlsError::DecryptFailed` and `BlsError::EnvelopeTooLarge`, for BLS24-509 envelopes that fail to authenticate or
  encode past their size bound.
- `BlsSignature::derive_share` and `BlsScheme::derive_sig_share`, deriving a participant's signature share from
  master signatures over one message, the G2 counterpart of `BlsPublicKey::derive_share`.
- `EcdsaSecretKey::dh_exchange`, emitting a `dh::EcdsaShared`, which holds the compressed shared point at
  `dh::ECDSA_SHARED_LEN` length.
- `EcdsaSecretKey::encrypt_ss_aes256cbcpkcs7_unauth_sha256dh` and
  `EcdsaSecretKey::decrypt_ss_aes256cbcpkcs7_unauth_sha256dh`, the encryption scheme defined in DIP-0015 used by
  DashPay for contact requests.
- `EcdsaError::InvalidCiphertext`, for an envelope that is malformed or badly padded.
- The `bls24` module and feature for BLS24-509 signatures, adding `Bls24SecretKey`, `Bls24PublicKey`,
  `Bls24Signature`, their byte types `Bls24SkBytes`, `Bls24PkBytes` and `Bls24SigBytes`, `Bls24PkHash`, the threshold
  shares `Bls24SkShare`, `Bls24PkShare` and `Bls24SigShare`. They report failures as `BlsError`.
- The `hke` module and feature for hybrid key encapsulation over secp256k1 and ML-KEM-768, adding
  `HkeDecapKey`, `HkeEncapKey`, their byte types `HkeDkBytes` and `HkeEkBytes`, `HkeCapsule`, `HkeShared`,
  `HkeEnvelope` and `HkeError`, with envelopes under it by `HkeEncapKey::encrypt_es_aes256gcm_hkdfsha256` and
  `HkeDecapKey::decrypt_es_aes256gcm_hkdfsha256`.
- The `mldsa` module and feature for ML-DSA-65 (FIPS 204) signatures, adding `MlDsaSecretKey`, `MlDsaPublicKey`,
  `MlDsaSignature`, their byte types `MlDsaSkBytes`, `MlDsaPkBytes` and `MlDsaSigBytes`, the `MlDsaCtxStr` context
  string and `MlDsaError`.
- The `mlkem` module and feature for ML-KEM-768 (FIPS 203) key encapsulation, adding `MlKemDecapKey`, `MlKemEncapKey`,
  their byte types `MlKemDkBytes` and `MlKemEkBytes`, `MlKemCapsule`, `MlKemShared` and `MlKemError`.
- The `slhdsa` module and feature for SLH-DSA-SHA2-128s (FIPS 205) signatures, adding `SlhDsaSecretKey`,
  `SlhDsaPublicKey`, `SlhDsaSignature`, their byte types `SlhDsaSkBytes`, `SlhDsaPkBytes` and `SlhDsaSigBytes`, the
  `SlhDsaCtxStr` context string and `SlhDsaError`.

### Changed

- Threshold interpolation and polynomial evaluation come from `bells::util`.
- **The BLS-IES scheme has been moved to `dash_pkc::dh` and renamed to reflect its explicit construction.**
  `dash_pkc::bls` no longer exports them.
  - `BlsIesBlob`, `BlsIesMulti`, `BlsIesBlobBytes` and `BlsIesMultiBytes` are now `dh::BlsEsEnvelope`,
    `dh::BlsEsMultiEnvelope`, `dh::BlsEsEnvelopeBytes` and `dh::BlsEsMultiEnvelopeBytes`.
    Their `TypeId::TYPE_ID` values change with their names.
  - Their `data` and `blobs` accessors are now `ciphertext` and `ciphertexts`, `to_blob` is now `to_envelope`.
  - `MAX_IES_RECIPIENTS` is now `dh::BLS_MAX_MULTI_RECIPIENTS`, `IV_SEED_LEN` is now `dh::BLS_IV_SEED_LEN`.
  - `BlsPublicKey::ies_encrypt_as` and `BlsPublicKey::ies_encrypt_multi_as` are now
    `BlsPublicKey::encrypt_es_aes256cbc_unauth_rawdh_as` and `BlsPublicKey::encrypt_multi_es_aes256cbc_unauth_rawdh_as`.
  - `BlsSecretKey::ies_decrypt_as` and `BlsSecretKey::ies_decrypt_multi_as` are now
    `BlsSecretKey::decrypt_es_aes256cbc_unauth_rawdh_as` and `BlsSecretKey::decrypt_multi_es_aes256cbc_unauth_rawdh_as`.
  - `BlsScheme::ies_seal_as`, `BlsScheme::ies_open_as` and `BlsScheme::ies_key` are now
    `BlsScheme::encrypt_es_aes256cbc_unauth_rawdh_as`, `BlsScheme::decrypt_es_aes256cbc_unauth_rawdh_as` and
    `BlsScheme::rawdh_key`.
  - `BlsDhBytes` is now `dh::BlsShared`, `BLS_DH_LEN` is now `dh::BLS_SHARED_LEN`.
- The `ecdsa` feature now depends on `aes` and `sha2`.
- **`BlsPublicKey::recover_shares` and `BlsSignature::recover_shares` under `BlsScChia` return the identity that
  cancelling shares recover, retaining compatibility.** They returned `InvalidPublicKey` and `InvalidSignature`.
  `BlsScIetf` still refuses it.
- `BlsError::InvalidCiphertextLength` reads "ciphertext is too short or not a whole number of cipher blocks".
- **The BLS12-381 items carry a `Bls12` prefix and move to `dash_pkc::bls12`.** `dash_pkc::bls` keeps the items common
  to BLS curves, and the old names remain there and in `dash_pkc::dh` as hidden aliases.
  - `BlsSecretKey`, `BlsPublicKey`, `BlsSignature`, `BlsSkBytes`, `BlsPkBytes`, `BlsSigBytes`, `BlsPkHash`,
    `BlsSkShare`, `BlsPkShare`, `BlsSigShare` and `BlsPointRepr` are now `Bls12SecretKey`, `Bls12PublicKey` and so on.
  - `BLS_SK_LEN`, `BLS_PK_LEN`, `BLS_SIG_LEN` and `BLS_PK_HASH_LEN` are now `BLS12_SK_LEN` and so on.
  - `dh::BlsEsEnvelope`, `dh::BlsEsMultiEnvelope`, `dh::BlsEsEnvelopeBytes`, `dh::BlsEsMultiEnvelopeBytes`,
    `dh::BlsShared`, `dh::BLS_IV_SEED_LEN`, `dh::BLS_MAX_MULTI_RECIPIENTS` and `dh::BLS_SHARED_LEN` are now
    `dh::Bls12EsEnvelope`, `dh::BLS12_IV_SEED_LEN` and so on.
  - `Fr`, `G1`, `G2`, `G1Affine` and `G2Affine` move to `dash_pkc::bls12` under their names.
  - Their `TypeId::TYPE_ID` values change with their names.
  - `BlsError`, `BlsShareId`, `BLS_ID_LEN`, `BlsSigId`, `BlsScheme`, `BlsSchemeId`, `BlsScChia` and `BlsScIetf` keep
    their names in `dash_pkc::bls`.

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
- Decoding `BlsIes{Blob,Multi}Bytes` (and by extension `BlsIes{Blob,Multi}`), enforces limits on lengths and counts.
  - A ciphertext length, blob count or blob length above `MAX_SER_SIZE` is rejected even when enough bytes remain.
  - A value past the remaining input is reported as `DecodeError::Eof`.
  - `BlsIesMultiBytes` rejects more than `MAX_IES_RECIPIENTS` ciphertexts.
- `BlsScheme::sk_to_bytes` returns `Zeroizing<[u8; 32]>` instead of a bare array. Code that binds the result as
  `[u8; 32]` must dereference it.
- `EcdsaRecSigBytes::from_raw` is renamed to `from_bytes`.

## [0.1.0-beta] - 2026-09-15

- Initial release.

[unreleased]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.4.0-beta...HEAD
[0.4.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.3.0-beta...dash-pkc-0.4.0-beta
[0.3.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.2.0-beta...dash-pkc-0.3.0-beta
[0.2.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-pkc-0.1.0-beta...dash-pkc-0.2.0-beta
[0.1.0-beta]: https://github.com/dashpay/base-sdk/releases/tag/dash-pkc-0.1.0-beta
