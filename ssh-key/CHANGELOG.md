# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.8.0-pre (unreleased)
### Added
- Support for `sk-ecdsa-sha2-nistp384@openssh.com` security keys, certificates,
  and signature verification.

## 0.8.0-rc.0 (2026-12-28)
### Added
- Re-export `Generate` with the `rand_core` feature. Ed25519 and both
  composites implement it for private keys and keypairs.
- Implement `AsRef` and `signature::KeypairRef` for `Ed25519Keypair` and
  `EcdsaKeypair`.

### Changed
- The `serde` feature now enables `alloc` and works without `std`.
- Pass the algorithm first in `KeyData::decode_as`, `KeypairData::decode_as`,
  `Certificate::decode_as`, and `KeyData::decode_as_certificate` ([#313]).
  For example, use `KeyData::decode_as(algorithm, &mut reader)`.
- `Signature::new` now takes `&[u8]` with or without `alloc`. To pass an
  owned `Vec<u8>` without copying, use `Signature::from_vec` with `alloc`.
- `Certificate::comment()` now returns `&Comment`, matching `PublicKey` and
  `PrivateKey`. Use `cert.comment().as_str_lossy()` for the previous behavior.
- Construct `Ed25519Keypair` and `EcdsaKeypair` with `new` and borrow their
  public keys with `public()`. Use `private()` for Ed25519 or
  `private_key_bytes()` for ECDSA. Match the curve on `EcdsaPublicKey`.
- Check that imported keys match when the corresponding algorithm is
  enabled, including PuTTY imports. Converting an Ed25519 keypair to
  `ed25519_dalek::SigningKey` now uses `From`.
- `MlDsa44Ed25519PrivateKey::{from_bytes, public_key}` and
  `MlDsa44Ed25519Keypair::from_seed` now return their values directly.
  Access the keypair's private fields through `public()` and `private()`.
- Borrow the key ID and principal names from the signed bytes.
  `Certificate::valid_principals` returns `Principals<'_>` in place of
  `&[String]`. Iteration yields `&str`, and indexed lookup with `get` is linear.
- `Certificate::critical_options` and `Certificate::extensions` now return
  `Options<'_>` borrowing the signed bytes. Both sections preserve binary
  payloads and distinguish flags from nested empty strings ([#651]).
- Accept opaque critical payloads when parsing and signing certificates.
  Applications must reject critical options they cannot recognize and enforce,
  including after successful `validate` or `validate_at` calls.
- Borrow the nonce and reserved bytes from the retained signed data.
- Require `ssh-encoding` v0.4.4 to derive `Decode` for RSA and DSA keys
  and certificate timestamps using their existing constructors.

### Removed
- Remove `LowerHex` and `UpperHex` for Ed25519 and ECDSA private keys.
- Replace Ed25519 and composite `random` methods with `Generate::generate_from_rng`
  or `Generate::try_generate_from_rng`. The latter preserves the RNG's error.
- Replace `certificate::OptionsMap` with `Options<'_>` and `OptionData<'_>`.
  Lookup is linear. Iterate once to check multiple entries.
- Replace `Builder::critical_option` and `Builder::extension` with
  `critical_option_data` and `extension_data`. Pass `[]` for a flag or
  `text.encode_vec()?` for an SSH string. See the [migration guide](README.md#migrating-from-07).

### Fixed
- Encode ECDSA private scalars as minimal SSH `mpint` values. Decoding
  still accepts padded scalars ([#680]).
- Zeroize PuTTY PPK passphrases and key material on drop, including
  when parsing or decryption fails ([#685], [#709]).

[#313]: https://github.com/RustCrypto/SSH/issues/313
[#651]: https://github.com/RustCrypto/SSH/issues/651
[#680]: https://github.com/RustCrypto/SSH/pull/680
[#685]: https://github.com/RustCrypto/SSH/pull/685
[#709]: https://github.com/RustCrypto/SSH/pull/709

## 0.7.1 (2026-12-19)
### Added
- Construct composite private keys from their components and access the individual
  components of MLDSA44-Ed25519 and MLDSA87-P384 keys ([#688])
- Support standalone ML-DSA-44, ML-DSA-65, and ML-DSA-87 keys and signatures from
  `draft-sfluhrer-ssh-mldsa-08` with the `mldsa-standalone` feature. Key generation,
  seed-based private key encoding, signing, and verification work without `alloc`.
  Enable `alloc` for SSHSIG and certificates using Go's `@golang.org` names ([#699])

### Changed
- Derive `Encode` for OpenSSH KDF options and require `ssh-encoding` v0.4.2
  ([#696], [#698])

### Security
- On Unix, `PrivateKey::write_openssh_file` restricts an existing file's permissions
  to at most `0o600` before truncating it and writing the private key ([#687])
- Require `p521` v0.14.1 or later when the `p521` feature is enabled. This raises
  the minimum `ecdsa` version to v0.17.1 for P-521 signing and verification
  ([RUSTSEC-2026-0662], [RUSTSEC-2026-0675])

[#687]: https://github.com/RustCrypto/SSH/pull/687
[#688]: https://github.com/RustCrypto/SSH/pull/688
[#696]: https://github.com/RustCrypto/SSH/pull/696
[#698]: https://github.com/RustCrypto/SSH/pull/698
[#699]: https://github.com/RustCrypto/SSH/pull/699
[RUSTSEC-2026-0662]: https://rustsec.org/advisories/RUSTSEC-2026-0662.html
[RUSTSEC-2026-0675]: https://rustsec.org/advisories/RUSTSEC-2026-0675.html

## 0.7.0 (2026-12-04)
### Added
- Decode a certificate or public key after reading its algorithm name with
  `Certificate::decode_as` and `public::KeyData::decode_as` ([#233])
- Find, read, and write keys in a user's SSH directory with `DotSsh` under `std` ([#257], [#259])
- Parse legacy `ssh-rsa` (RSA/SHA-1) signatures ([#263])
- Serialize and deserialize `SshSig` with `serde`, using PEM for human-readable
  formats and the SSH binary encoding for other formats ([#264])
- Implement `core::error::Error` for `ssh_key::Error` in `no_std` builds ([#303])
- Recognize the `rsa-sha2-256-cert-v01@openssh.com` and `rsa-sha2-512-cert-v01@openssh.com`
  certificate algorithm names ([#311])
- Verify and explicitly select legacy RSA/SHA-1 signatures with the `rsa` and `sha1`
  features. The default RSA signer uses SHA-512 ([#315], [#323])
- Read encrypted and unencrypted PuTTY PPK v2 and v3 private keys with
  `PrivateKey::from_ppk` under the new `ppk` feature ([#324])
- Implement `Hash` for `Fingerprint` ([#330])
- Preserve non-UTF-8 comments in OpenSSH private keys ([#347])
- Read and write OpenSSH public and private keys through `std::io::Read` and
  `Write` with `read_openssh` and `write_openssh` ([#378])
- Re-export `ssh-cipher` and `ssh-encoding` as `ssh_key::cipher` and `ssh_key::encoding` ([#379])
- Sign and verify SSHSIG messages using a precomputed hash or a streaming digest with
  the `*_prehash` and `*_digest` methods and `AssociatedHashAlg` ([#384], [#385])
- Decode certificates embedded in public keys as `KeyData::Certificate`. Use
  `certificate()` or `into_certificate()` to extract one ([#449])
- Support `ssh-mldsa44-ed25519` composite keys, signatures, and certificates,
  interoperable with OpenSSH 10.6 ([#583])
- Support `ssh-mldsa87-p384` composite keys, signatures, and certificates from
  `draft-ietf-sshm-composite-sigs-01` ([#654])
- Generate keys, sign, and verify with either composite algorithm without `alloc`.
  Enable them independently with `mldsa44-ed25519` and `mldsa87-p384` ([#655], [#661])

### Changed
- Certificate validity timestamps use the full SSH `u64` range. The `valid_after_time`
  and `valid_before_time` accessors now return `Option<SystemTime>` ([#209])
- P-521 signing uses deterministic nonces and no longer requires operating-system randomness ([#225])
- RSA and DSA key components are private. Use their constructors and accessors in
  place of struct literals and field access. RSA keys also expose `key_size()` ([#269], [#274], [#275])
- Switch to Rust 2024 edition ([#354])
- Move `Mpint` into `ssh-encoding` and retain the `ssh_key::Mpint` re-export ([#359])
- Public and private key `comment()` accessors now require `alloc` and return `&Comment`.
  Use `as_bytes()`, `as_str()`, or `as_str_lossy()` to select a representation ([#360])
- Key encryption and KDF initialization accept fallible RNGs and report `Error::RngFailure` ([#362])
- With `rsa` or `dsa` enabled, `Mpint` conversions use `encoding::Uint`
  (`crypto_bigint::BoxedUint`) in place of `num_bigint_dig::BigUint` ([#362])
- File-based key readers and writers accept `impl AsRef<Path>` ([#378], [#383])
- The `std` feature no longer enables `std` in the underlying cryptographic backends ([#394])
- Upgrade `rand_core` to v0.10, `sec1` to v0.8, and `sha1` and `sha2` to v0.11 ([#466], [#476], [#480], [#481])
- Upgrade `bcrypt-pbkdf` to v0.11 and the `signature` traits to v3 ([#494], [#501])
- Replace `subtle::ConstantTimeEq` implementations with `ctutils::CtEq` ([#507])
- Upgrade `hmac` to v0.13 ([#519])
- Report signature errors without an underlying `ssh_key::Error` as `Error::Signature` ([#523])
- Upgrade `dsa` to v0.7, `ed25519-dalek` to v3, the NIST curve crates to v0.14,
  and `argon2` to v0.6 ([#571], [#572], [#573], [#582])
- Make `sha2` optional and enable it by default. With defaults disabled, enable
  `sha2` for fingerprints and certificate validation. The SSHSIG digest and prehash
  methods still work with an application-supplied SHA-2 implementation ([#602])
- Raise the minimum supported Rust version from 1.65 to 1.87 ([#610])
- Key and certificate `Decode` and `decode_as` implementations take `&mut Decoder<impl Reader>` ([#618])
- `Mpint` stores unsigned magnitudes of up to 16,384 bits. Decoding rejects negative
  values and encoding writes canonical SSH integers ([#622])
- Raise the default bcrypt-PBKDF cost for new encrypted OpenSSH keys from 16 to 32 rounds ([#624])
- Reject decoded binary input larger than 128 MiB ([#628])
- Limit certificates to 256 principals when building or decoding them ([#633])
- Use `ssh-encoding`'s decoder constructors and derives for key types, preserving their
  wire formats and validation ([#663], [#664], [#666])
- Upgrade `ssh-encoding` and `ssh-cipher` to v0.4 ([#668], [#669])

### Removed
- Remove the crate's separate 2,048-bit RSA minimum for generation and conversion.
  Those operations now use the `rsa` backend's size policy ([#412])
- Remove `Mpint::from_positive_bytes` and `as_positive_bytes`. Use `from_bytes`
  and `as_bytes` for unsigned big-endian magnitudes ([#622])

### Fixed
- Read OpenSSH private keys with an empty comment and no padding ([#216])
- Preserve both distinct prime factors when converting an SSH keypair to an RSA private key ([#218])
- Detect the Base64 line width when reading PEM-wrapped OpenSSH private keys ([#252])
- Accept the extra padding PuTTYgen writes on unencrypted OpenSSH private keys ([#321])
- Decode short P-521 private scalars ([#351])
- Encode a certificate held in `KeyData` with its certificate algorithm name exactly once ([#451])
- Handle OpenSSH's `u64::MAX` no-expiry sentinel in certificate system-time conversion ([#504])
- Encode the flags and counter for `sk-ecdsa-sha2-nistp256@openssh.com` signatures
  after the length-prefixed ECDSA signature ([#532])
- Restore the `getrandom` feature and re-export the matching `getrandom` crate ([#539])
- Accept repeated spaces, tabs, and leading whitespace in `known_hosts` entries ([#619])
- Accept ECDSA private scalars as short as 24 bytes, padding them to the curve size ([#623])
- Reject custom certificate algorithms with an empty name or domain ([#629])
- Reject trailing bytes in `Signature::try_from(&[u8])` and binary `SshSig`
  deserialization with `serde` ([#631])
- Include the CRT coefficient `iqmp` when comparing RSA private keys ([#635])

### Security
- Reject certificates used as CA keys when decoding or signing certificates ([#604])
- Require `ctutils` v0.4.8, which includes constant-time mask generation and
  comparison fixes ([#610], [RUSTSEC-2026-0385])
- Upgrade the optional `rsa` backend to v0.10, which fixes the upstream RSA
  decryption timing issue ([#613], [RUSTSEC-2023-0071])
- Check that bcrypt-PBKDF rounds are in `1..=1_048_576` when reading or writing the
  KDF parameters and before deriving an OpenSSH encryption key ([#624], [#625])
- Bound Argon2 parameters from PuTTY PPK files to 1 GiB of memory, 1,024 passes,
  and 64 lanes before running the KDF ([#626])
- Keep private key material out of PPK parse errors by omitting the input text ([#636])
- Verify and re-encode certificates using the exact bytes signed by the CA.
  This preserves valid signatures over noncanonical field encodings and rejects
  changes to signed bytes that decode to the same value ([#659])
- Raise the `curve25519-dalek` minimum to v5.1 for `ed25519` and `mldsa44-ed25519`.
  This fixes an arithmetic error in the x86-64 AVX-512 backend ([RUSTSEC-2026-0620])

[#209]: https://github.com/RustCrypto/SSH/pull/209
[#216]: https://github.com/RustCrypto/SSH/pull/216
[#218]: https://github.com/RustCrypto/SSH/pull/218
[#225]: https://github.com/RustCrypto/SSH/pull/225
[#233]: https://github.com/RustCrypto/SSH/pull/233
[#252]: https://github.com/RustCrypto/SSH/pull/252
[#257]: https://github.com/RustCrypto/SSH/pull/257
[#259]: https://github.com/RustCrypto/SSH/pull/259
[#263]: https://github.com/RustCrypto/SSH/pull/263
[#264]: https://github.com/RustCrypto/SSH/pull/264
[#269]: https://github.com/RustCrypto/SSH/pull/269
[#274]: https://github.com/RustCrypto/SSH/pull/274
[#275]: https://github.com/RustCrypto/SSH/pull/275
[#303]: https://github.com/RustCrypto/SSH/pull/303
[#311]: https://github.com/RustCrypto/SSH/pull/311
[#315]: https://github.com/RustCrypto/SSH/pull/315
[#321]: https://github.com/RustCrypto/SSH/pull/321
[#323]: https://github.com/RustCrypto/SSH/pull/323
[#324]: https://github.com/RustCrypto/SSH/pull/324
[#330]: https://github.com/RustCrypto/SSH/pull/330
[#347]: https://github.com/RustCrypto/SSH/pull/347
[#351]: https://github.com/RustCrypto/SSH/pull/351
[#354]: https://github.com/RustCrypto/SSH/pull/354
[#359]: https://github.com/RustCrypto/SSH/pull/359
[#360]: https://github.com/RustCrypto/SSH/pull/360
[#362]: https://github.com/RustCrypto/SSH/pull/362
[#378]: https://github.com/RustCrypto/SSH/pull/378
[#379]: https://github.com/RustCrypto/SSH/pull/379
[#383]: https://github.com/RustCrypto/SSH/pull/383
[#384]: https://github.com/RustCrypto/SSH/pull/384
[#385]: https://github.com/RustCrypto/SSH/pull/385
[#394]: https://github.com/RustCrypto/SSH/pull/394
[#412]: https://github.com/RustCrypto/SSH/pull/412
[#449]: https://github.com/RustCrypto/SSH/pull/449
[#451]: https://github.com/RustCrypto/SSH/pull/451
[#466]: https://github.com/RustCrypto/SSH/pull/466
[#476]: https://github.com/RustCrypto/SSH/pull/476
[#480]: https://github.com/RustCrypto/SSH/pull/480
[#481]: https://github.com/RustCrypto/SSH/pull/481
[#494]: https://github.com/RustCrypto/SSH/pull/494
[#501]: https://github.com/RustCrypto/SSH/pull/501
[#504]: https://github.com/RustCrypto/SSH/pull/504
[#507]: https://github.com/RustCrypto/SSH/pull/507
[#519]: https://github.com/RustCrypto/SSH/pull/519
[#523]: https://github.com/RustCrypto/SSH/pull/523
[#532]: https://github.com/RustCrypto/SSH/pull/532
[#539]: https://github.com/RustCrypto/SSH/pull/539
[#571]: https://github.com/RustCrypto/SSH/pull/571
[#572]: https://github.com/RustCrypto/SSH/pull/572
[#573]: https://github.com/RustCrypto/SSH/pull/573
[#582]: https://github.com/RustCrypto/SSH/pull/582
[#583]: https://github.com/RustCrypto/SSH/pull/583
[#602]: https://github.com/RustCrypto/SSH/pull/602
[#604]: https://github.com/RustCrypto/SSH/pull/604
[#610]: https://github.com/RustCrypto/SSH/pull/610
[#613]: https://github.com/RustCrypto/SSH/pull/613
[#618]: https://github.com/RustCrypto/SSH/pull/618
[#619]: https://github.com/RustCrypto/SSH/pull/619
[#622]: https://github.com/RustCrypto/SSH/pull/622
[#623]: https://github.com/RustCrypto/SSH/pull/623
[#624]: https://github.com/RustCrypto/SSH/pull/624
[#625]: https://github.com/RustCrypto/SSH/pull/625
[#626]: https://github.com/RustCrypto/SSH/pull/626
[#628]: https://github.com/RustCrypto/SSH/pull/628
[#629]: https://github.com/RustCrypto/SSH/pull/629
[#631]: https://github.com/RustCrypto/SSH/pull/631
[#633]: https://github.com/RustCrypto/SSH/pull/633
[#635]: https://github.com/RustCrypto/SSH/pull/635
[#636]: https://github.com/RustCrypto/SSH/pull/636
[#654]: https://github.com/RustCrypto/SSH/pull/654
[#655]: https://github.com/RustCrypto/SSH/pull/655
[#659]: https://github.com/RustCrypto/SSH/pull/659
[#661]: https://github.com/RustCrypto/SSH/pull/661
[#663]: https://github.com/RustCrypto/SSH/pull/663
[#664]: https://github.com/RustCrypto/SSH/pull/664
[#666]: https://github.com/RustCrypto/SSH/pull/666
[#668]: https://github.com/RustCrypto/SSH/pull/668
[#669]: https://github.com/RustCrypto/SSH/pull/669
[RUSTSEC-2023-0071]: https://rustsec.org/advisories/RUSTSEC-2023-0071.html
[RUSTSEC-2026-0385]: https://rustsec.org/advisories/RUSTSEC-2026-0385.html
[RUSTSEC-2026-0620]: https://rustsec.org/advisories/RUSTSEC-2026-0620.html

## 0.6.7 (2024-10-15)
### Fixed
- Parsing `AuthorizedKeys` with whitespace in comments ([#289])
- `mpint` decoding in ECDSA signatures ([#290], [#291])

[#289]: https://github.com/RustCrypto/SSH/pull/289
[#290]: https://github.com/RustCrypto/SSH/pull/290
[#291]: https://github.com/RustCrypto/SSH/pull/291

## 0.6.6 (2024-04-11)
### Added
- impl `decode_as` for `KeypairData` ([#211])

### Changed
- clarify SSH vs OpenSSH formats ([#206])

### Fixed
- fix `certificate::OptionsMap` encoding ([#207])
- fixup `EcdsaPrivateKey` Debug impl ([#210])

[#206]: https://github.com/RustCrypto/SSH/pull/206
[#207]: https://github.com/RustCrypto/SSH/pull/207
[#210]: https://github.com/RustCrypto/SSH/pull/210
[#211]: https://github.com/RustCrypto/SSH/pull/211

## 0.6.5 (2024-03-12)
### Added
- `Sk*` constructors ([#201], [#204])

### Changed
- Simplify DSA signature encoding ([#193])

### Fixed
- Correct erroneous signature constants ([#202])

[#193]: https://github.com/RustCrypto/SSH/pull/193
[#201]: https://github.com/RustCrypto/SSH/pull/201
[#202]: https://github.com/RustCrypto/SSH/pull/202
[#204]: https://github.com/RustCrypto/SSH/pull/204

## 0.6.4 (2024-01-11)
### Added
- `Algorithm::Other` signature support ([#189])

### Fixed
- Add newline to `PublicKey::write_openssh_file` output ([#188])
- `DsaKeypair::try_sign` format error ([#191])

[#188]: https://github.com/RustCrypto/SSH/pull/188
[#189]: https://github.com/RustCrypto/SSH/pull/189
[#191]: https://github.com/RustCrypto/SSH/pull/191

## 0.6.3 (2023-11-20)
### Added
- `SkEcdsaSha2NistP256` signature validation ([#169])
- `p521` feature ([#180])

### Changed
- Maximum certificate timestamp time is now `i64::MAX` ([#175])

### Fixed
- Handle leading zeroes in `Mpint::from_positive_bytes` ([#171])

[#169]: https://github.com/RustCrypto/SSH/pull/169
[#171]: https://github.com/RustCrypto/SSH/pull/171
[#175]: https://github.com/RustCrypto/SSH/pull/175
[#180]: https://github.com/RustCrypto/SSH/pull/180

## 0.6.2 (2023-10-15)
### Added
- `SshSig` usage examples ([#166], [#167])

[#166]: https://github.com/RustCrypto/SSH/pull/166
[#167]: https://github.com/RustCrypto/SSH/pull/167

## 0.6.1 (2023-08-15)
### Fixed
- `minimal-versions` correctness for `sec1` dependency ([#154])

[#154]: https://github.com/RustCrypto/SSH/pull/154

## 0.6.0 (2023-08-13)
### Added
- Partial support for U2F signature verification ([#44])
- Support for `aes256-gcm@openssh.com` encryption ([#75])
- "randomart" public key fingerprint visualizations ([#77])
- `PrivateKey::encrypt_with_cipher` ([#79])
- Propagate `ssh_key::Error` through `signature::Error` ([#82])
- `crypto` feature ([#83])
- Support for AES-CBC, ChaCha20Poly1305, and TDES encryption ([#118])
- Basic support for nonstandard SSH key algorithms ([#136])
- Impl `Hash` for `PublicKey` and its parts ([#145], [#149])

### Changed
- Bump `signature` crate dependency to v2 ([#58])
- Use `ssh_key::Error` as error type for `TryFrom<&[u8]>` impl on `Signature` ([#59])
- Bump elliptic curve and password hash deps; MSRV 1.65 ([#66])
  - `bcrypt-pbkdf` v0.10
  - `dsa` v0.6
  - `p256` v0.13
  - `p384` v0.13
  - `sec1` v0.7
- Use `&mut impl CryptoRngCore` for RNGs ([#67])
- Make `certificate::Builder::new` fallible ([#71])
- Rename `MPInt` => `Mpint` ([#76])
- Split `AlgorithmUnknown` and `AlgorithmUnsupported` ([#81])
- Bump `rsa` dependency to v0.9 ([#107])
- Extract symmetric encryption into `ssh-cipher` crate ([#125])
- Bump `ed25519-dalek` dependency to v2 ([#146])
- Bump `ssh-encoding` dependency to v0.2 ([#147])

### Fixed
- DSA signature encoding ([#115])
- `certificate::Builder::new_with_validity_times` ([#143])

[#44]: https://github.com/RustCrypto/SSH/pull/44
[#58]: https://github.com/RustCrypto/SSH/pull/58
[#59]: https://github.com/RustCrypto/SSH/pull/59
[#66]: https://github.com/RustCrypto/SSH/pull/66
[#67]: https://github.com/RustCrypto/SSH/pull/67
[#71]: https://github.com/RustCrypto/SSH/pull/71
[#75]: https://github.com/RustCrypto/SSH/pull/75
[#76]: https://github.com/RustCrypto/SSH/pull/76
[#77]: https://github.com/RustCrypto/SSH/pull/77
[#79]: https://github.com/RustCrypto/SSH/pull/79
[#81]: https://github.com/RustCrypto/SSH/pull/81
[#82]: https://github.com/RustCrypto/SSH/pull/82
[#83]: https://github.com/RustCrypto/SSH/pull/83
[#107]: https://github.com/RustCrypto/SSH/pull/107
[#115]: https://github.com/RustCrypto/SSH/pull/115
[#118]: https://github.com/RustCrypto/SSH/pull/118
[#125]: https://github.com/RustCrypto/SSH/pull/125
[#136]: https://github.com/RustCrypto/SSH/pull/136
[#143]: https://github.com/RustCrypto/SSH/pull/143
[#145]: https://github.com/RustCrypto/SSH/pull/145
[#146]: https://github.com/RustCrypto/SSH/pull/146
[#147]: https://github.com/RustCrypto/SSH/pull/147
[#149]: https://github.com/RustCrypto/SSH/pull/149

## 0.5.1 (2022-10-25)
### Changed
- README.md improvements ([#41])

[#41]: https://github.com/RustCrypto/SSH/pull/41

## 0.5.0 (2022-10-25)
### Added
- `p384` feature ([#21])
- `dsa` feature ([#22], [#23])
- "[sshsig]" support ([#28])

### Changed
- Bump `p256` to v0.11 ([#10])
- Bump MSRV to 1.60 ([#16])
- Bump `rsa` to v0.7 ([#20])
- Use `ssh-encoding` encoding crate ([#29], [#37])

### Removed
- `fingerprint` feature removed, now always-on ([#27])

[#10]: https://github.com/RustCrypto/SSH/pull/10
[#16]: https://github.com/RustCrypto/SSH/pull/16
[#20]: https://github.com/RustCrypto/SSH/pull/20
[#21]: https://github.com/RustCrypto/SSH/pull/21
[#22]: https://github.com/RustCrypto/SSH/pull/22
[#23]: https://github.com/RustCrypto/SSH/pull/23
[#27]: https://github.com/RustCrypto/SSH/pull/27
[#28]: https://github.com/RustCrypto/SSH/pull/28
[#29]: https://github.com/RustCrypto/SSH/pull/29
[#37]: https://github.com/RustCrypto/SSH/pull/37
[sshsig]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.sshsig?annotate=HEAD

## 0.4.3 (2022-09-25)
### Changed
- Move source code repository to <https://github.com/RustCrypto/SSH> ([#1])

[#1]: https://github.com/RustCrypto/SSH/pull/1

## 0.4.2 (2022-05-02)
### Added
- Support for parsing keys out of the ssh known_hosts file format
- Export `RsaPrivateKey`
- `From` conversions between algorithmic-specific key types and `PublicKey`/`PrivateKey`

## 0.4.1 (2022-04-26)
### Added
- Internal `UnixTime` helper type

### Changed
- Bump `pem-rfc7468` dependency to v0.6.0
- Further restrict maximum allowed timestamps

## 0.4.0 (2022-04-12)
### Added
- Private key decryption support
- Private key encryption support
- Ed25519 keygen/sign/verify support using `ed25519-dalek`
- Private key encryption
- Certificate decoder
- Certificate encoder
- Certificate validation support
- FIDO/U2F (`sk-*`) certificate and key support
- `certificate::Builder` (i.e. SSH CA support)
- ECDSA/NIST P-256 keygen/sign/verify support using `p256` crate
- RSA keygen/sign/verify support using `rsa` crate
- SHA-512 fingerprint support
- `serde` support

### Changed
- Consolidate `KdfAlg` and `KdfOpts` into `Kdf`
- Rename `CipherAlg` => `Cipher`

### Removed
- `PrivateKey::kdf_alg`

## 0.3.0 (2022-03-16)
### Added
- `FromStr` impls for key types
- `PublicKey` encoder
- `AuthorizedKeys` parser
- `PrivateKey::public_key` and `From` conversions
- `PrivateKey` encoder
- Validate private key padding bytes
- File I/O methods for `PrivateKey` and `PublicKey`
- SHA-256 fingerprint support

### Changed
- Use `pem-rfc7468` for private key PEM parser
- Make `PublicKey`/`PrivateKey` fields private

## 0.2.0 (2021-12-29)
### Added
- OpenSSH private key decoder
- `MPInt::as_positive_bytes`

### Changed
- `MPInt` validates the correct number of leading zeroes are used

## 0.1.0 (2021-12-02)
- Initial release
