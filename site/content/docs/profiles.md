+++
title = "TLS profiles"
description = "Every TLS rule of BDEW AS4, BSI TR-03116-3 and BSI TR-02102-2: versions, cipher suites, groups, signature schemes and extensions, each with its table."
weight = 30
[extra]
seo_title = "BDEW AS4 and BSI TR-03116-3 TLS cipher suites"
+++

**MUST** items are `required` in the profile; **SHOULD** and **MAY** items are
`optional`. An item in neither list is not allowed. The certificate rules are on
[Certificates](@/docs/certificates.md).

## BDEW AS4 (`BDEW_AS4`)

AS4 takes every TLS rule from TR-03116-3 and changes these:

| Rule | AS4 | Source |
|---|---|---|
| Cipher suites | every suite TR-03116-3 *recommends* becomes MUST: 4 for TLS 1.2, 3 for TLS 1.3 | AS4-Profil 2.2.6.1 |
| Client authentication | REQUIRED, wherever TLS terminates | AS4-Profil 2.2.6.1 |
| SNI | MUST be supported and used | RzÜ AS4 Kap. 3 |
| Revocation | CRL only; a CRL unreachable for 3 days means distrust its CA | RzÜ 5.4, CP 4.9 |
| Key pairs | separate EC key pairs for TLS, signature and encryption | AS4-Profil 2.3.4.4 |

## BSI TR-03116-3 (`BSI_TR_03116_3`)

TLS between SM-PKI participants in the WAN and in market communication (Stand 2025,
chapter 4).

| | MUST | SHOULD | Table |
|---|---|---|---|
| Versions | TLS 1.2 | TLS 1.3 | §4.1.2 |
| TLS 1.2 suites | ECDHE-ECDSA AES-128-CBC-SHA256, AES-128-GCM-SHA256 | AES-256-CBC-SHA384, AES-256-GCM-SHA384 | 7, 8 |
| TLS 1.2 curves | secp256r1, brainpoolP256r1, brainpoolP384r1 | brainpoolP512r1, secp384r1 | 7, 8 |
| TLS 1.2 signatures | ECDSA with SHA-256, SHA-384, SHA-512 | — | 9 |
| TLS 1.3 suites | AES-128-GCM-SHA256 | AES-256-GCM-SHA384, AES-128-CCM-SHA256 | 11, 12 |
| TLS 1.3 groups | brainpoolP256r1tls13, brainpoolP384r1tls13, secp256r1 | brainpoolP512r1tls13, secp384r1 | 13, 14 |
| TLS 1.3 signatures | ECDSA brainpool ×3, secp256r1, secp384r1 | — | 15 |
| TLS 1.3 certificate signatures | ECDSA brainpool ×3 | — | 16 |
| Mutual TLS | yes | | §4.1.1 |
| Session lifetime | ≤ 48 h, resumptions included | | §4.1.2 |
| Encrypt-then-MAC | MUST from 2025, or a GCM suite | | §4.2.2.2 |
| Extended Master Secret | | SHOULD | §4.2.2.2 |
| Renegotiation, 0-RTT | MUST NOT | | §4.1.2, §4.3 |

Anything not in these tables MUST NOT be supported (§4.2.1, §4.3.1).

## BSI TR-02102-2 (`BSI_TR_02102_2`)

The German federal recommendation for TLS at a 120-bit security level (version 2026-01).
It recommends and does not mandate, so every item is `optional`. It is also the
crypto baseline for [IEC 62443](@/docs/iec-62443.md).

| | Recommended | Table |
|---|---|---|
| Versions | TLS 1.3 (preferred, 2032+), TLS 1.2 (to 2031) | 2 |
| TLS 1.2 suites | ECDHE-ECDSA and ECDHE-RSA with AES-GCM, CCM and CBC; DHE-RSA (to 2029) | 3 |
| TLS 1.2 groups | secp256/384/521r1, brainpoolP256/384/512r1, ffdhe3072/4096 (to 2029) | 6 |
| TLS 1.2 signatures | ECDSA with SHA-2; RSA-PSS | 7, 8, 11 |
| TLS 1.3 suites | AES-128-GCM, AES-256-GCM, AES-128-CCM (no ChaCha20) | 13 |
| TLS 1.3 groups | secp256/384/521r1, brainpool…tls13, ffdhe3072/4096 (no X25519) | 10 |
| TLS 1.3 signatures | ECDSA (NIST, Brainpool), RSA-PSS | 11, 12 |
| Keys | ECDSA ≥ 250 bit, RSA ≥ 3000 bit | 14 |
| Certificate signatures | ECDSA with SHA-2, RSA-PSS with SHA-2 | 12 |
| Encrypt-then-MAC | required with CBC suites | notes to 3 |
| 0-RTT | SHOULD NOT | §3.4.1 |

The profile leaves out three groups of entries:

- entries recommended only up to 2025 or 2026: `rsa_pkcs1`, static (EC)DH,
  `RSA_PSK`, `psk_ke`;
- DSA and `TLS_DHE_DSS`, which are not in FIPS 186-5;
- the PSK suites of Tab. 5, which are not certificate-based.

## Notes on reading the tables

- **TLS 1.2 signature codes.** In TLS 1.2, `ecdsa_secp256r1_sha256` (0x0403) means "ECDSA
  with SHA-256" on any curve. Only TLS 1.3 binds the code to a curve.
- **Two code points per Brainpool curve.** Group 26 (TLS 1.2) and group 31 (TLS 1.3) are
  the same curve. A session that uses the wrong one for its version is a violation.
