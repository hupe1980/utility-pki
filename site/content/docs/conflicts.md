+++
title = "Where standards disagree"
description = "CCM_8, Brainpool, renegotiation, resumption and expiry: what one utility TLS profile requires, another forbids."
weight = 30
+++

Putting the profiles side by side shows where a device that speaks more than one
protocol cannot use a single TLS configuration.

## CCM_8

- **IEEE 2030.5** allows only `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`.
- **EEBUS SHIP**'s installation requirements say it SHOULD NOT be used.

`EEBUS_SHIP.common_suites(&IEEE_2030_5, …)` is empty: an inverter that speaks both needs
two TLS endpoints.

## Brainpool or NIST curves

- **BSI TR-03116-3** and the **BDEW AS4** profile prefer Brainpool; BDEW AS4 requires a
  brainpoolP256r1 certificate key.
- **EEBUS SHIP** and **IEEE 2030.5** require P-256 keys.

A home energy manager that talks EEBUS in the house and TR-03116-3 towards a smart-meter
gateway needs two certificates.

## Renegotiation and resumption

- **IEC 62351-3** specifies TLS 1.2 renegotiation for key renewal on long-lived SCADA
  links. rustls does not implement renegotiation.
- **EEBUS SHIP** makes session resumption a SHOULD; the eebus crate disables it.
- **IEEE 2030.5** implementations disable renegotiation and tickets.

## Certificate expiry

- **IEEE 2030.5** device certificates never expire (notAfter 99991231235959Z).
- **EEBUS SHIP** trusts a pinned key, and expiry plays no role.
- **PKI-based profiles** (TR-03116-3, BDEW AS4, IEC 62351-3) check validity normally.

## What TLS libraries can offer

| Profile needs | rustls | OpenSSL |
|---|---|---|
| CBC suites (EEBUS mandatory, TR-03116-3) | no | yes |
| CCM / CCM_8 (IEEE 2030.5) | no | yes |
| Brainpool in TLS 1.3 (RFC 8734) | no | 3.2 or later |
| TLS 1.2 renegotiation (IEC 62351-3) | no | yes |

This is why some crates in the stack use rustls and others OpenSSL, and why
`utility-pki` keeps the profile separate from any TLS library.
