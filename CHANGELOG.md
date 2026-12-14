# Changelog

All notable changes to `spatie-ssl-certificate` will be documented in this file.

## 1.1.4 - 2026-12-14

- Update rustls to 0.23.48 and replace its deprecated ring provider with aws-lc-rs.
- Keep TLS 1.2 and TLS 1.3 certificate downloads and independent trust and hostname checks.

## 1.1.2 - 2026-12-01

- Reject DNS wildcard matches for IP addresses in certificate metadata coverage checks.
- Avoid cloning certificate data during serialization and allocating domain lists for coverage checks.

## 1.1.1 - 2026-11-30

- Update dependencies to their latest stable versions.
- Preserve lowercase hashes and fingerprints with the updated digest crates.

## 1.1.0 - 2026-11-30

- Add `Downloader::with_ca_path` for subject-hashed CA directories, optionally combined with a CA bundle. Pass `None` to clear the directory.

## 1.0.0 - 2026-11-24

- Download leaf certificates and peer-supplied chains with TLS verification enabled by default.
- Read PEM and DER certificates, query names and algorithms, check dates and domains, and calculate fingerprints.
- Store certificates with Serde and restore them from validated DER properties.
