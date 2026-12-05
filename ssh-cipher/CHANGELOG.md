# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0 (2026-12-04)
### Changed
- Raise the minimum supported Rust version from 1.85 to 1.87 ([#610])
- Update the optional `encoding` feature to `ssh-encoding` v0.4. When decoding a
  `Cipher`, pass a `&mut Decoder<impl Reader>` to `Decode::decode` ([#618], [#668])

### Fixed
- Implement `BlockModeDecrypt::decrypt_with_backend` for `Decryptor`. Both CBC and CTR
  now support decrypting from one buffer into another without panicking ([#640])
- Check key and IV lengths against the selected cipher in `Encryptor::new` and
  `Decryptor::new`. A mismatched key returns `Error::KeySize` and a mismatched IV
  returns `Error::IvSize` ([#642])
- Correct the key order in the `ChaCha20Poly1305` packet encryption documentation and
  example. The first 32 bytes encrypt the body and derive the Poly1305 key. The last
  32 bytes encrypt the packet length ([#649])

### Security
- Require `ctutils` v0.4.8 for the `chacha20poly1305` feature, including upstream
  constant-time fixes for mask generation and `u128` comparisons ([#610], [RUSTSEC-2026-0385])

[#610]: https://github.com/RustCrypto/SSH/pull/610
[#618]: https://github.com/RustCrypto/SSH/pull/618
[#640]: https://github.com/RustCrypto/SSH/pull/640
[#642]: https://github.com/RustCrypto/SSH/pull/642
[#649]: https://github.com/RustCrypto/SSH/pull/649
[#668]: https://github.com/RustCrypto/SSH/pull/668
[RUSTSEC-2026-0385]: https://rustsec.org/advisories/RUSTSEC-2026-0385.html

## 0.3.0 (2026-06-28)
### Added
- `Decryptor` and `Encryptor` ([#253], [#533], [#534])
- `ChaCha20Poly1305` implementing SSH-flavored construction with `aead` API ([#256], [#370])
- `zeroize` feature ([#283])
- `core::error::Error` support ([#303])
- `getrandom` and `rand_core` feature passthroughs ([#535])
- `encoding` feature ([#560])

### Changed
- Upgrade to 2024 edition; MSRV 1.85 ([#354])
- Migrate from `subtle` to `ctutils` ([#507])
- Consolidate `aes` feature instead of per-block-mode features ([#530])
- Upgrade low-level symmetric crypto dependencies ([#516])
  - `aes` v0.9
  - `ctr` v0.10
  - `chacha20` v0.10
  - `des` v0.9
  - `poly1305` v0.9
- Upgrade `ssh-encoding` to v0.3 ([#537])
- Upgrade AEAD dependencies ([#557])
  - `aead` 0.6
  - `aes-gcm` v0.11

### Removed
- `std` feature ([#303])

[#253]: https://github.com/RustCrypto/SSH/pull/253
[#256]: https://github.com/RustCrypto/SSH/pull/256
[#283]: https://github.com/RustCrypto/SSH/pull/283
[#303]: https://github.com/RustCrypto/SSH/pull/303
[#354]: https://github.com/RustCrypto/SSH/pull/354
[#370]: https://github.com/RustCrypto/SSH/pull/370
[#507]: https://github.com/RustCrypto/SSH/pull/507
[#516]: https://github.com/RustCrypto/SSH/pull/516
[#530]: https://github.com/RustCrypto/SSH/pull/530
[#533]: https://github.com/RustCrypto/SSH/pull/533
[#534]: https://github.com/RustCrypto/SSH/pull/534
[#535]: https://github.com/RustCrypto/SSH/pull/535
[#537]: https://github.com/RustCrypto/SSH/pull/537
[#557]: https://github.com/RustCrypto/SSH/pull/557
[#560]: https://github.com/RustCrypto/SSH/pull/560

## 0.2.0 (2023-08-11)
- Initial release

## 0.1.0
- Skipped to synchronize versions with `ssh-encoding`
