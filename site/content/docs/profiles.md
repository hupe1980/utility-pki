+++
title = "The profiles"
description = "Versions, cipher suites, groups, certificate keys, trust and revocation for each utility TLS profile."
weight = 20
+++

Every profile below is **transcribed** from the Open Utility Stack crate that implements
it today; see [Status](@/docs/status.md). An empty list means the profile does not
restrict that item.

## EEBUS SHIP (`EEBUS_SHIP`)

Device-to-device energy management: heat pumps, wallboxes, home energy managers.

| | |
|---|---|
| Versions | TLS 1.2 |
| Suites | ECDHE-ECDSA with AES-128-CBC-SHA256 (mandatory, §9.4), AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| Groups | secp256r1 (mandatory, §9.3), brainpoolP256r1, brainpoolP384r1 |
| Peer keys | ECDSA P-256 |
| Trust | pinned SKI of a self-signed certificate; mutual |
| Notes | CCM_8 SHOULD NOT be used; no renegotiation or compression; records ≤ 1024 bytes |

## IEC 62351-3 (`IEC_62351_3`)

TLS for TCP-based SCADA: IEC 60870-5-104 (port 19998) and IEC 61850 MMS (port 3782).

| | |
|---|---|
| Versions | TLS 1.2, 1.3 |
| Suites | TLS 1.3 AES-GCM and ChaCha20; TLS 1.2 ECDHE-ECDSA and ECDHE-RSA with AES-GCM |
| Trust | CA chain; mutual |
| Notes | an AEAD subset of the standard's lists; renegotiation for key renewal is specified |

## IEEE 2030.5 / CSIP (`IEEE_2030_5`)

DER communication (inverters, batteries) in the US and Australia.

| | |
|---|---|
| Versions | TLS 1.2 |
| Suites | ECDHE-ECDSA-AES128-CCM_8 only (§6.7) |
| Groups, signatures, keys | P-256, ECDSA-SHA256 |
| Trust | CA chain; mutual |
| Notes | device certificates never expire (notAfter 99991231235959Z) |

## BSI TR-03116-3 (`BSI_TR_03116_3`)

TLS in the German energy sector.

| | |
|---|---|
| Versions | TLS 1.2, 1.3 |
| Suites | ECDHE-ECDSA with AES-128/256-GCM and AES-128/256-CBC; TLS 1.3 AES-128/256-GCM |
| Groups | brainpoolP256r1/384r1/512r1, secp256r1, secp384r1; Brainpool TLS 1.3 groups |
| Signatures | ECDSA only, no RSA or EdDSA |
| Trust | CA chain; mutual |

## BDEW AS4 / SM-PKI (`BDEW_AS4_SM_PKI`)

Market communication between German energy market participants.

| | |
|---|---|
| Crypto | as TR-03116-3 |
| Peer keys | ECDSA brainpoolP256r1 |
| Trust | the SM-PKI root only; no wildcards; mutual |
| Revocation | required: CRL distribution point, three-day rule |

## OCPP security profiles 2 and 3 (`OCPP_SECURITY_PROFILE_2`, `_3`)

Charging station to backend.

| | |
|---|---|
| Versions | TLS 1.2, 1.3 |
| Suites | not restricted here (the TLS library's safe defaults) |
| Trust | CA chain; profile 3 adds client certificates (CN = station identity) |
| Notes | Basic auth password 16–40 characters (profile 2); no wildcard server certificates |

## OpenADR 3 (`OPENADR_3`)

Demand response over HTTPS.

| | |
|---|---|
| Versions | TLS 1.2, 1.3 |
| Authentication | bearer token; client certificates optional |
