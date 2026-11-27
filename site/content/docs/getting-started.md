+++
title = "Getting started"
description = "Add utility-pki, describe a negotiated session, and check it against a profile."
weight = 10
+++

## What it is for

A protocol crate that speaks TLS (an EEBUS stack, an OCPP backend, an IEC 104 controlling
station) has two jobs: configure its TLS library to offer only what the standard allows,
and refuse a session that slipped through anyway. utility-pki holds the rules for both, as
data, so they are written once and tested once.

It does not perform TLS. Your TLS library negotiates; utility-pki judges the result.

## Add the crate

```toml
[dependencies]
utility-pki = "0.1"
```

It has no dependencies and works without `std`.

## Check a session

After the handshake, read what was negotiated from your TLS library and describe it:

```rust
use utility_pki::profiles::IEC_62351_3;
use utility_pki::{CipherSuite, NamedGroup, PublicKey, Session, TlsVersion};

let session = Session {
    version: TlsVersion::TLS13,
    cipher_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
    group: Some(NamedGroup::SECP384R1),
    signature_scheme: None,
    mutual_auth: true,
    peer_key: Some(PublicKey::Ec(NamedGroup::SECP384R1)),
    peer_cert_validity_days: Some(365),
};

let report = IEC_62351_3.check(&session);
if !report.is_ok() {
    for v in report.violations() {
        eprintln!("refusing session: {v}");
    }
}
```

If a profile restricts groups or peer keys and you leave them as `None`, the check
reports that it could not decide (`GroupUnknown`, `PeerKeyUnknown`) rather than passing.

## Configure your TLS library from a profile

```rust
use utility_pki::profiles::BSI_TR_03116_3;
use utility_pki::TlsVersion;

for suite in BSI_TR_03116_3.suites_for(TlsVersion::TLS12) {
    // map `suite.0` (the IANA code) to your library's suite type
}
for group in BSI_TR_03116_3.groups {
    // likewise for groups
}
```

A `rustls` adapter that does this mapping is planned. Until then, compare the profile
with your library: rustls, for example, has no CCM suites and no CBC suites, so it cannot
meet EEBUS SHIP's or IEEE 2030.5's mandatory suite.

## One device, two profiles

```rust
let mut both = [utility_pki::CipherSuite(0); 8];
let n = EEBUS_SHIP.common_suites(&BSI_TR_03116_3, &mut both);
```

An empty intersection means no single TLS configuration satisfies both; the device needs
two endpoints.

## Read the profile, not just the check

Each profile has `notes` for what a session check cannot see: renegotiation intervals,
record sizes, key usage extensions, password lengths. They are for people building the
configuration.

```sh
cargo run --example profiles   # prints every profile with its notes
```
