# utility-pki

**TLS and certificate profiles for utility protocols as checkable data: one policy, many protocol stacks.**

[![CI](https://github.com/hupe1980/utility-pki/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/utility-pki/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](https://github.com/hupe1980/utility-pki/blob/main/src/lib.rs)

**[Documentation](https://hupe1980.github.io/utility-pki/) · [API reference](https://docs.rs/utility-pki)**

> 🚧 **Pre-release. Every profile is transcribed, not verified.** Each profile is taken
> from the Open Utility Stack crate that already implements it (file and line are in
> `Profile::status`), not yet checked clause by clause against the primary text.
> Several of those crates say themselves that they do not hold the full standard.
> Use the profiles as "what the stack does today, in one place", not as a
> certification claim.

Every utility protocol brings its own TLS rules: EEBUS SHIP pins TLS 1.2 on P-256 with
self-signed certificates, IEEE 2030.5 allows exactly one CCM_8 suite, BSI TR-03116-3
wants Brainpool curves, IEC 62351-3 wants mutual TLS for SCADA. Today each protocol
crate re-implements its own. utility-pki states them once, as data, and checks a
negotiated session against them:

```rust
use utility_pki::profiles::BDEW_AS4_SM_PKI;
use utility_pki::{CipherSuite, NamedGroup, PublicKey, Session, TlsVersion};

let session = Session {
    version: TlsVersion::TLS12,
    cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    group: Some(NamedGroup::BRAINPOOLP256R1),
    signature_scheme: None,
    mutual_auth: true,
    peer_key: Some(PublicKey::Ec(NamedGroup::BRAINPOOLP256R1)),
    peer_cert_validity_days: Some(730),
};
let report = BDEW_AS4_SM_PKI.check(&session);
assert!(report.is_ok());
for violation in report.violations() {
    eprintln!("{violation}");
}
```

## Profiles

| Profile | Versions | Suites | Keys | Mutual | Transcribed from |
|---|---|---|---|---|---|
| `EEBUS_SHIP` | 1.2 | ECDHE-ECDSA CBC/GCM/ChaCha | ECDSA P-256, pinned SKI | yes | eebus |
| `IEC_62351_3` | 1.2, 1.3 | AEAD subset (ECDHE GCM, TLS 1.3) | any | yes | iec60870 |
| `IEEE_2030_5` | 1.2 | ECDHE-ECDSA-AES128-CCM_8 only | ECDSA P-256 | yes | ieee2030-5 |
| `BSI_TR_03116_3` | 1.2, 1.3 | ECDHE-ECDSA GCM/CBC, TLS 1.3 GCM; Brainpool groups | any | yes | asx |
| `BDEW_AS4_SM_PKI` | 1.2, 1.3 | as TR-03116-3 | ECDSA brainpoolP256r1, CRL required | yes | asx |
| `OCPP_SECURITY_PROFILE_2` / `_3` | 1.2, 1.3 | not restricted | not restricted | SP3 only | ocpp-kit |
| `OPENADR_3` | 1.2, 1.3 | not restricted | not restricted | no | openadr |

Each profile also carries its source clause, trust model (CA chain or pinned key),
revocation rule and notes for what a session check cannot see (renegotiation, key
usage, record size).

## What it does

- **IANA identifiers** for versions, cipher suites, named groups and signature schemes,
  with names; unknown codes from a peer stay representable.
- **Profiles as data**, with source, verification status, trust and revocation rules.
- **`Profile::check`**: every violation of a negotiated session, without allocating.
- **`Profile::common_suites`**: what a device that must satisfy two profiles can offer.

Planned: verification of every profile against its primary text, a `rustls` adapter that
turns a profile into a client or server configuration, and certificate checks (key usage,
EKU, validity, policy OIDs) from the peer's DER certificate.

## Design

- **`no_std`, no allocator, no dependencies.** Profiles are `const` data; the check is pure.
- **Empty means not restricted.** A profile states what its standard restricts and nothing
  more. A deployment may be stricter.
- **Honest status.** `Status::Transcribed` names where a profile came from until it is
  verified.

## Part of Open Utility Stack

utility-pki is a shared crate for the
[Open Utility Stack](https://hupe1980.github.io/open-utility-stack/) protocol crates
(eebus, iec60870, iec61850-kit, ieee2030-5, asx, ocpp-kit, openadr) and the platforms
built on them.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Not affiliated with the IEC, the BSI, the BDEW, the EEBUS Initiative, the Open Charge
Alliance, the OpenADR Alliance or the IEEE.
