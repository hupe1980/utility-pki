# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-30

First release.

### Added

- Profiles, taken table by table from the primary texts:
  - `BDEW_AS4`: AS4-Profil 1.2, RzÜ AS4 2.6, TR-03109-4 1.2.1 and CP SM-PKI 1.1.2;
  - `BSI_TR_03116_3`: Stand 2025;
  - `BSI_TR_02102_2`: 2026-01.
- `Profile` with per-version `VersionRules`, required and optional items (`Allowed`),
  RFC 2119 levels for TLS extensions (`Level`), and certificate rules (`CertRules`).
- `Profile::check` for a negotiated `Session`, and `Profile::audit` for a configured
  `Offer`. `audit` is version-aware, including `NotAllowedWith`.
- `Profile::openssl` exports an `openssl.cnf` section, with every name verified against
  OpenSSL.
- `x509` feature: `Certificate::from_der`, a strict DER reader with no dependency and no
  allocator, and `Profile::check_certificate`.
- IANA identifiers: `TlsVersion`, `CipherSuite`, `NamedGroup`, `SignatureScheme`.
- Examples `profiles`, `openssl` and `certificate`.

[Unreleased]: https://github.com/hupe1980/utility-pki/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hupe1980/utility-pki/releases/tag/v0.1.0
