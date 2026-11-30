---
title: Downloading certificates
weight: 5
---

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

This disables chain and peer name verification. Only do this to inspect an invalid certificate, never to authenticate a server.

The fluent downloader lets you disable chain verification with `with_verify_peer(false)` and peer name verification with `with_verify_peer_name(false)` independently. Disabling either weakens authentication. Handshake signatures are always checked by rustls, even when both checks are disabled.

## Using your own CA bundle

By default the peer is verified against the CA bundle of your system. You can verify it against your own bundle of trusted root certificates instead.

```rust,no_run
# use spatie_ssl_certificate::SslCertificate;
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
# let host_name = "spatie.be";
SslCertificate::download()
    .with_ca_file("/path/to/cacert.pem")
    .for_host(host_name)?;
# Ok(())
# }
```

This replaces the system roots. An unreadable or malformed CA bundle fails instead of silently disabling verification. An empty combined trust store also fails. The downloader does not fetch missing intermediates or check revocation through OCSP or CRLs.

## Using a hashed CA directory

Use `with_ca_path` to load trusted root certificates from a directory prepared with `openssl rehash /path/to/certs` or `c_rehash`. Pass an owned `PathBuf` or `Some(PathBuf)`:

```rust,no_run
# use spatie_ssl_certificate::SslCertificate;
use std::path::PathBuf;
# fn main() -> Result<(), spatie_ssl_certificate::Error> {
SslCertificate::download()
    .with_ca_path(PathBuf::from("/path/to/certs"))
    .for_host("spatie.be")?;
# Ok(())
# }
```

Only PEM files named `<8 hex digits>.<number>`, such as `a3418fda.0`, are loaded. Symlinks created by `openssl rehash` are supported, as are ordinary files with those names. Other entries are ignored. rustls loads all matching certificates eagerly; it does not perform OpenSSL's lazy hash lookup. An unreadable directory, unreadable matching file, malformed certificate or empty combined trust store returns an error.

You can combine `with_ca_file` and `with_ca_path`. Both sources are trusted, so the root can be in either. Setting either option replaces system roots, consistent with `with_ca_file` alone. If neither is set, system trust is unchanged.

Pass `None` to clear a previously selected directory without changing a CA file:

```rust
# use spatie_ssl_certificate::Downloader;
use std::path::PathBuf;

let downloader = Downloader::new()
    .with_ca_path(PathBuf::from("/path/to/certs"))
    .with_ca_path(None);
# let _ = downloader;
```

## Downloading the full chain

Use `with_full_chain(true).get_certificates(host_name)` to get all certificates sent by the server. The leaf comes first and duplicate certificates are removed. Without that option, only the leaf is returned. `for_host()` always returns the leaf.

The result contains the chain the server sent, not the local trust store. Servers normally omit the root certificate.

## Timeouts and SNI

`set_timeout(Duration::from_secs(30))` sets the timeout for TCP connection attempts and the TLS handshake together. The default is 30 seconds. A zero timeout is rejected. DNS uses the operating system's synchronous resolver and is not covered by this timeout.

SNI is enabled by default. `using_sni(false)` turns it off without disabling hostname verification. `from_ip_address()` changes the connection target, but the original host name is still used for SNI and verification. An explicit port in the URL takes precedence over `using_port()`.

This package only performs a TLS handshake. It sends no HTTP request and never follows redirects.

## Socket context options

`with_socket_context_options()` accepts `SocketOptions`. Set `bind_address` for a local bind address and port, `ipv6_only` for `IPV6_V6ONLY`, `tcp_nodelay` for TCP_NODELAY or `reuse_address` for SO_REUSEADDR. The bind address family must match the connection target.

rustls negotiates TLS 1.2 or 1.3 with modern cipher suites. A server that only supports obsolete TLS versions or algorithms cannot be inspected through this downloader, even with verification disabled. You can still parse its certificate from a PEM file or DER bytes.
