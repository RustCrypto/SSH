# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.3 (2026-12-28)
### Added
- Use `#[ssh(skip)]` to omit a field from the wire format. By default,
  decoding initializes skipped fields with `Default::default()` ([#712]).
- Use `#[ssh(try_new = Self::new)]` to decode a struct through a fallible
  constructor. It receives only the wire fields, in declaration order,
  and can validate them or compute skipped fields ([#712]).

[#712]: https://github.com/RustCrypto/SSH/pull/712

## 0.4.2 (2026-12-16)
### Added
- Derive `Encode` and `Decode` for enums with `#[ssh(tag = "string")]`. Each variant
  has a unique SSH string tag. Use `private_use` to require RFC 4251 private-use names ([#695])
- Use `body = "length_prefixed"` to encode the variant fields as a separate SSH string.
  With this option, a `#[ssh(other)]` variant can skip or preserve unknown tags and bodies ([#695])

[#695]: https://github.com/RustCrypto/SSH/pull/695

## 0.4.1 (2026-12-05)
### Added
- Use `#[ssh(crate = path)]` on a struct or enum to override the path to `ssh-encoding`
  in derived `Encode` and `Decode` implementations. The default is `::ssh_encoding` ([#676])

[#676]: https://github.com/RustCrypto/SSH/pull/676

## 0.4.0 (2026-12-04)
### Added
- Use `#[ssh(error = crate::Error)]` on a struct or enum to select its derived `Decode::Error`. The default is `ssh_encoding::Error` ([#665])

### Changed
- Upgrade the `syn` dependency from v2 to v3 ([#576])
- Derived `Decode::decode` implementations now take `&mut Decoder<impl Reader>` to match
  the `ssh-encoding` 0.4 API ([#618])
- Both derives now reject `#[ssh(...)]` attributes on enum variants at compile time.
  Earlier versions silently ignored these attributes ([#644])

### Fixed
- Use the four-byte SSH wire length for `#[repr(usize)]` enum discriminants on 64-bit
  targets and preserve unknown `usize` tags in `Error::InvalidDiscriminant` ([#643])
- Match enum discriminants by their evaluated value when decoding. For example, a variant
  declared with `1 | 2` accepts only the wire tag `3` ([#643])
- Allow enum variants with a field named `writer` to derive `Encode` ([#643])

[#576]: https://github.com/RustCrypto/SSH/pull/576
[#618]: https://github.com/RustCrypto/SSH/pull/618
[#643]: https://github.com/RustCrypto/SSH/pull/643
[#644]: https://github.com/RustCrypto/SSH/pull/644
[#665]: https://github.com/RustCrypto/SSH/pull/665

## 0.3.0 (2026-05-10)
Initial release. Earlier versions skipped to match v0.3 release of `ssh-cipher`/`ssh-encoding`.
