---
title: Introduction
weight: 1
---

Read X.509 certificates from a file, a PEM string, DER bytes, or a TLS server.

- Inspect names, dates, key algorithms, and fingerprints.
- Check domain coverage without contacting a server.
- Download certificates with chain and host name verification enabled by default.
- Serialize the original certificate with Serde and parse it again on reload.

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

The example uses a synthetic certificate with sample names, not a trusted certificate issued to Spatie. Parsing a certificate does not authenticate it. `is_valid` checks dates and optional domain coverage; the downloader performs TLS verification separately.

This is the Rust version of [spatie/ssl-certificate](https://github.com/spatie/ssl-certificate).

## Downloading invalid certificates

If you want to download certificates even if they are invalid (for example, if they are expired), you can turn off verification explicitly:

```rust,no_run
# use spatie_ssl_certificate::Downloader;
# use std::time::Duration;
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
# let timeout_in_seconds = 30;
let certificate = Downloader::download_certificate_from_url(
    "expired.badssl.com",
    Duration::from_secs(timeout_in_seconds),
    false,
)?;
# Ok(())
# }
```

This disables both chain and peer name verification. Use it only to inspect a certificate, never to authenticate a server. Handshake signatures are still checked by rustls.

Continue with [installation](installation-and-setup.md) and [usage](usage.md).
