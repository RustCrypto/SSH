# [RustCrypto]: SSH Protocol

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]
[![Project Chat][chat-image]][chat-link]

[Documentation][docs-link]

## About

Pure Rust implementation of the SSH protocol as described in [RFC4251]/[RFC4253] as well as
OpenSSH-specific extensions (WIP).

Enable the `mlkem768x25519-sha256` feature for the hybrid ML-KEM-768 and X25519 key exchange
described in [RFC 10042]. It works with default features disabled and requires no allocator.

## License

Licensed under either of:

 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/ssh-protocol?logo=rust
[crate-link]: https://crates.io/crates/ssh-protocol
[docs-image]: https://docs.rs/ssh-protocol/badge.svg
[docs-link]: https://docs.rs/ssh-protocol/
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.87+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/346919-SSH
[build-image]: https://github.com/RustCrypto/SSH/actions/workflows/ssh-protocol.yml/badge.svg
[build-link]: https://github.com/RustCrypto/SSH/actions/workflows/ssh-protocol.yml

[//]: # (links)

[RustCrypto]: https://github.com/rustcrypto
[RFC4251]: https://datatracker.ietf.org/doc/html/rfc4251
[RFC4253]: https://datatracker.ietf.org/doc/html/rfc4253
[RFC 10042]: https://www.rfc-editor.org/rfc/rfc10042.html
