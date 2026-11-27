# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- IANA identifiers: `TlsVersion`, `CipherSuite`, `NamedGroup`, `SignatureScheme`.
- `Profile` with source, `Status`, versions, suites, groups, signature schemes, peer key
  rules, mutual authentication, `Trust`, `Revocation` and notes.
- `Profile::check` against a negotiated `Session`, returning every `Violation`;
  `Profile::common_suites`; `Profile::suites_for`.
- Profiles transcribed from the Open Utility Stack crates: EEBUS SHIP, IEC 62351-3
  (AEAD subset), IEEE 2030.5, BSI TR-03116-3, BDEW AS4 / SM-PKI, OCPP security
  profiles 2 and 3, OpenADR 3.
- Example `profiles`.
