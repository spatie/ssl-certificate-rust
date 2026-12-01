# A class to validate SSL certificates

[![Latest version on crates.io](https://img.shields.io/crates/v/spatie-ssl-certificate.svg?style=flat-square)](https://crates.io/crates/spatie-ssl-certificate)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/ssl-certificate-rust/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/ssl-certificate-rust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/spatie/ssl-certificate-rust/blob/main/LICENSE.md)
[![Total downloads](https://img.shields.io/crates/d/spatie-ssl-certificate.svg?style=flat-square)](https://crates.io/crates/spatie-ssl-certificate)

Read X.509 certificate metadata from a file, a PEM string, DER bytes, or a TLS server.

- Inspect names, validity dates, key algorithms, and fingerprints.
- Check domain coverage and validity at an explicit time.
- Download a leaf certificate or peer-supplied chain with verification enabled by default.
- Store certificates with Serde without trusting cached metadata on reload.

```rust
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
# let certificate_data = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/documentation.pem"));
use spatie_ssl_certificate::SslCertificate;

let certificate = SslCertificate::create_from_string(certificate_data)?;

assert_eq!(certificate.domain(), "spatie.be");
assert!(certificate.applies_to_url("https://www.spatie.be"));
println!("Expires at {}", certificate.expiration_date());
# Ok(())
# }
```

This example uses a synthetic certificate with sample names, not a trusted certificate issued to Spatie. Loading a certificate only parses it; it does not verify its chain of trust.

This is the Rust version of [spatie/ssl-certificate](https://github.com/spatie/ssl-certificate). It uses rustls for TLS and x509-parser for certificate metadata.

## Support us

[<img src="https://spatie.be/github-ad-image/ssl-certificate-rust.jpg" alt="Support Spatie's open source work" width="419px" />](https://spatie.be/github-ad-click/ssl-certificate-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Installation

Requires Rust 1.89 or newer. Add the crate to your `Cargo.toml`:

```toml
[dependencies]
spatie-ssl-certificate = "1"
```

## Usage

You can create an instance of `SslCertificate` with this named constructor:

```rust,no_run
# use spatie_ssl_certificate::SslCertificate;
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
let certificate = SslCertificate::create_for_host_name("spatie.be")?;
# Ok(())
# }
```

Read the guides for:

- [Certificate properties and validity checks](docs/usage.md).
- [Chain downloads, custom trust stores, and TLS options](docs/downloading-certificates.md).
- [All v1 documentation](https://spatie.be/docs/ssl-certificate-rust/v1/introduction).

Downloads verify the certificate chain and host name against the system CA bundle by default. `is_valid` checks dates and optional domain coverage only; it does not establish trust for a certificate loaded from a file or string.

To use a subject-hashed CA directory prepared with `openssl rehash`:

```rust,no_run
# use spatie_ssl_certificate::SslCertificate;
use std::path::PathBuf;
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
let certificate = SslCertificate::download()
    .with_ca_path(PathBuf::from("/path/to/certs"))
    .for_host("spatie.be")?;
# Ok(())
# }
```

You can combine this with `with_ca_file`. Both sources are trusted instead of system roots. `with_ca_path(None)` clears the directory and leaves other settings unchanged. rustls loads the hashed files eagerly, rather than using OpenSSL's lazy lookup. See the [CA directory guide](docs/downloading-certificates.md#using-a-hashed-ca-directory) for details.

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

See [all quality checks](https://github.com/spatie/ssl-certificate-rust/blob/main/docs/testing.md). The README and Markdown guides are tested by rustdoc, including setup on hidden `# ` lines.

Tests use local TLS servers and certificate fixtures. They do not depend on public hosts being reachable. Network examples compile without contacting those hosts.

## Changelog

See [CHANGELOG.md](https://github.com/spatie/ssl-certificate-rust/blob/main/CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/spatie/ssl-certificate-rust/blob/main/CONTRIBUTING.md) and the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/).

Using an AI coding agent? Load Apollo's [rust-best-practices skill](https://github.com/apollographql/skills/tree/main/skills/rust-best-practices) when writing or reviewing code in this package.

## Security Vulnerabilities

Report vulnerabilities privately using the instructions in [SECURITY.md](https://github.com/spatie/ssl-certificate-rust/blob/main/SECURITY.md).

## Credits

- [Spatie](https://github.com/freekmurze)
- [All contributors](https://github.com/spatie/ssl-certificate-rust/graphs/contributors)

## License

The MIT License (MIT). See [LICENSE.md](https://github.com/spatie/ssl-certificate-rust/blob/main/LICENSE.md).
