# A class to validate SSL certificates

[![Latest version on crates.io](https://img.shields.io/crates/v/spatie-ssl-certificate.svg?style=flat-square)](https://crates.io/crates/spatie-ssl-certificate)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/ssl-certificate-rust/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/ssl-certificate-rust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/spatie/ssl-certificate-rust/blob/main/LICENSE.md)
[![Total downloads](https://img.shields.io/crates/d/spatie-ssl-certificate.svg?style=flat-square)](https://crates.io/crates/spatie-ssl-certificate)

Read X.509 certificate metadata from files, PEM strings, DER bytes or TLS servers. Check domain coverage and validity dates.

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

## Support us

[<img src="https://spatie.be/github-ad-image/ssl-certificate-rust.jpg" width="419px" />](https://spatie.be/github-ad-click/ssl-certificate-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Documentation

All documentation is available [on our documentation site](https://spatie.be/docs/ssl-certificate-rust/v1/introduction).

You can install the package with Cargo:

```sh
cargo add spatie-ssl-certificate
```

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details.

## Security vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Spatie](https://github.com/freekmurze)
- [All contributors](https://github.com/spatie/ssl-certificate-rust/graphs/contributors)

## License

The MIT License (MIT). See [LICENSE.md](https://github.com/spatie/ssl-certificate-rust/blob/main/LICENSE.md).
