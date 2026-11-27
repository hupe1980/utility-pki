+++
title = "Status"
description = "Every utility-pki profile is transcribed from working code and not yet verified against its primary text."
weight = 80
+++

## Transcribed, not verified

Every profile is `Status::Transcribed`: taken from the Open Utility Stack crate that
already implements the standard, with file and line, on 2026-11-27.

| Profile | Transcribed from | Caveat in the source crate |
|---|---|---|
| EEBUS SHIP | eebus `src/tls.rs`, `src/cert.rs` | the §9.4 CBC suite is cited as §9.1 in its notes |
| IEC 62351-3 | iec60870 `src/tls/config.rs` | the standard is not held; Ed. 2.0 (2023) mandatory list unverified |
| IEEE 2030.5 | ieee2030-5 `src/runtime.rs`, `src/security/profile.rs` | |
| BSI TR-03116-3 | asx `src/transport/tls.rs` | cites TR-03116-3 tables 7, 8, 11, 15 |
| BDEW AS4 / SM-PKI | asx `src/transport/tls.rs`, `src/profile.rs` | |
| OCPP 2 / 3 | ocpp-kit `src/transport/` | suites not pinned (library defaults) |
| OpenADR 3 | openadr `src/vtn/tls.rs` | |

Verifying each profile against its primary text is the first roadmap item. A verified
profile switches to `Status::Verified`.

## Not yet implemented

- A `rustls` adapter that builds a client or server configuration from a profile.
- Certificate checks from the peer's DER certificate: key usage, EKU, validity, policy
  OIDs, SKI.
- IEC 62351-4 (MMS application-layer security) and IEC 62351-9 (key management).
- The OCPP 2.0.1 required suite list (A00.FR.3xx), which ocpp-kit does not pin today.

## Verification today

- Tests pin the behaviour each consumer relies on: SHIP rejects TLS 1.3 and CCM_8,
  IEEE 2030.5 accepts only CCM_8, BDEW AS4 requires a Brainpool key, OCPP 3 requires
  mutual TLS, and EEBUS and IEEE 2030.5 share no suite.
- Consistency tests: unique ids, no duplicate suites, every suite matches an allowed
  version, every suite has a name.
- `no_std` builds for Cortex-M and RISC-V; no panic path in the release build.
