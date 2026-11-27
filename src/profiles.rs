//! The profiles this crate ships.
//!
//! **Every profile is [`Status::Transcribed`]:** taken from the Open Utility Stack crate
//! that already implements it (file and line in the status), not yet checked clause by
//! clause against the primary text. Several of those crates say themselves that they do
//! not hold the full standard. Treat a profile as "what the stack does today, in one
//! place", and the status as the to-do list for verification (ROADMAP M1).

use crate::ids::{CipherSuite as C, NamedGroup as G, SignatureScheme as S, TlsVersion as V};
use crate::profile::{KeyRule, Profile, Revocation, Status, Trust};

const TLS12: &[V] = &[V::TLS12];
const TLS12_13: &[V] = &[V::TLS13, V::TLS12];

/// EEBUS SHIP: device-to-device energy management (heat pumps, wallboxes, HEMS).
pub const EEBUS_SHIP: Profile = Profile {
    id: "eebus-ship",
    name: "EEBUS SHIP",
    source: "EEBUS SHIP specification §9 (TLS), §12.1 (mutual authentication)",
    status: Status::Transcribed("eebus src/tls.rs:24-89, src/cert.rs:13-46"),
    versions: TLS12,
    cipher_suites: &[
        // §9.4 SHALL. Not offered by rustls; eebus reports the gap.
        C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ],
    groups: &[G::SECP256R1, G::BRAINPOOLP256R1, G::BRAINPOOLP384R1],
    signature_schemes: &[],
    peer_keys: &[KeyRule::Ec(G::SECP256R1)],
    mutual_auth: true,
    trust: Trust::Pinned,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 is mandatory (§9.4); rustls does not implement it",
        "secp256r1 is mandatory (§9.3); brainpoolP256r1 and brainpoolP384r1 are permitted",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 SHOULD NOT be used (installation requirements A.4)",
        "trust by SKI (SHA-1 of the public key, RFC 5280 method 1), which must be present; self-signed",
        "no renegotiation, no compression; records of at most 1024 bytes, 512 recommended (§9.2)",
        "session resumption is a SHOULD (§9.6)",
    ],
};

/// IEC 62351-3 for IEC 60870-5-104 and IEC 61850 MMS (TCP-based SCADA).
pub const IEC_62351_3: Profile = Profile {
    id: "iec-62351-3",
    name: "IEC 62351-3 (AEAD subset)",
    source: "IEC 62351-3:2014+A1+A2 / Ed. 2.0 (2023), with IEC 62351-4 for MMS",
    status: Status::Transcribed("iec60870 src/tls/config.rs:19-31, src/tls/deviations.md; standard not held"),
    versions: TLS12_13,
    cipher_suites: &[
        C::TLS_AES_256_GCM_SHA384,
        C::TLS_AES_128_GCM_SHA256,
        C::TLS_CHACHA20_POLY1305_SHA256,
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ],
    groups: &[],
    signature_schemes: &[],
    peer_keys: &[],
    mutual_auth: true,
    trust: Trust::CaChain,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "an AEAD subset: TLS_RSA_WITH_AES_128_CBC_SHA256 and TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 are not included",
        "the mandatory suite list of Ed. 2.0 (2023) is not verified",
        "TLS 1.2 session renegotiation for key renewal is specified; rustls does not support it",
        "IEC 60870-5-104 over TLS uses port 19998; IEC 61850 MMS over TLS port 3782",
    ],
};

/// IEEE 2030.5 (SEP 2.0) and CSIP: DER communication.
pub const IEEE_2030_5: Profile = Profile {
    id: "ieee-2030-5",
    name: "IEEE 2030.5 / CSIP",
    source: "IEEE 2030.5-2018 §6.7 (TLS), §6.11 (certificates)",
    status: Status::Transcribed("ieee2030-5 src/runtime.rs:68-84, src/security/profile.rs:59-160,345-352"),
    versions: TLS12,
    cipher_suites: &[C::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8],
    groups: &[G::SECP256R1],
    signature_schemes: &[S::ECDSA_SECP256R1_SHA256],
    peer_keys: &[KeyRule::Ec(G::SECP256R1)],
    mutual_auth: true,
    trust: Trust::CaChain,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 is the only suite (§6.7); rustls does not implement CCM",
        "device certificates do not expire: notAfter 99991231235959Z (§6.11.6)",
        "device leaf: critical KeyUsage, not a CA, critical device policy OID, RFC 4108 hardware SAN",
        "no renegotiation, compression or session tickets",
    ],
};

const TR_03116_3_SUITES: &[C] = &[
    C::TLS_AES_128_GCM_SHA256,
    C::TLS_AES_256_GCM_SHA384,
    C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    C::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
];
const TR_03116_3_GROUPS: &[G] = &[
    G::BRAINPOOLP256R1,
    G::BRAINPOOLP384R1,
    G::BRAINPOOLP512R1,
    G::SECP256R1,
    G::SECP384R1,
    G::BRAINPOOLP256R1_TLS13,
    G::BRAINPOOLP384R1_TLS13,
    G::BRAINPOOLP512R1_TLS13,
];
const TR_03116_3_SIGNATURES: &[S] = &[
    S::ECDSA_SECP256R1_SHA256,
    S::ECDSA_SECP384R1_SHA384,
    S::ECDSA_SECP521R1_SHA512,
    S::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
    S::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
    S::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
];

/// BSI TR-03116-3: TLS in the German energy sector (smart metering infrastructure).
pub const BSI_TR_03116_3: Profile = Profile {
    id: "bsi-tr-03116-3",
    name: "BSI TR-03116-3",
    source: "BSI TR-03116-3 §4: Tabelle 7 (TLS 1.2 suites), 8 (TLS 1.2 groups), 11 (TLS 1.3 groups), 15 (signatures)",
    status: Status::Transcribed("asx src/transport/tls.rs:25-43,153-157"),
    versions: TLS12_13,
    cipher_suites: TR_03116_3_SUITES,
    groups: TR_03116_3_GROUPS,
    signature_schemes: TR_03116_3_SIGNATURES,
    peer_keys: &[],
    mutual_auth: true,
    trust: Trust::CaChain,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "no RSA and no EdDSA signatures (§4.3.2.1)",
        "TLS 1.3 with Brainpool needs RFC 8734 support in the TLS library",
    ],
};

/// BDEW AS4 market communication over the SM-PKI: TR-03116-3 plus the market rules.
pub const BDEW_AS4_SM_PKI: Profile = Profile {
    id: "bdew-as4",
    name: "BDEW AS4 / SM-PKI",
    source: "BDEW AS4-Profil 1.2 Kap. 2.2.6.1, 2.3.4.4; RzÜ AS4 2.6 Kap. 5.4; CP SM-PKI Anhang A.7.1",
    status: Status::Transcribed("asx src/transport/tls.rs:71-80, src/profile.rs:168-171,360-395"),
    versions: TLS12_13,
    cipher_suites: TR_03116_3_SUITES,
    groups: TR_03116_3_GROUPS,
    signature_schemes: TR_03116_3_SIGNATURES,
    peer_keys: &[KeyRule::Ec(G::BRAINPOOLP256R1)],
    mutual_auth: true,
    trust: Trust::CaChain,
    revocation: Revocation::Required,
    max_cert_validity_days: None,
    notes: &[
        "the SM-PKI root is the only trust anchor; no wildcard certificates (CP SM-PKI A.7.1)",
        "revocation by CRL distribution point, with the three-day rule (RzÜ AS4 2.6 Kap. 5.4)",
        "separate key pairs for signature, encryption and TLS (Kap. 2.3.4.4)",
    ],
};

/// OCPP security profile 2: TLS with server authentication, Basic auth for the station.
pub const OCPP_SECURITY_PROFILE_2: Profile = Profile {
    id: "ocpp-sp2",
    name: "OCPP security profile 2",
    source: "OCPP 2.0.1 Part 2 §A 1.3 Table 12; OCPP 1.6 Security Whitepaper",
    status: Status::Transcribed(
        "ocpp-kit src/transport/security.rs:29-117, src/transport/tls.rs:1-5,145-170",
    ),
    versions: TLS12_13,
    cipher_suites: &[],
    groups: &[],
    signature_schemes: &[],
    peer_keys: &[],
    mutual_auth: false,
    trust: Trust::CaChain,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "cipher suites are not pinned here: ocpp-kit uses the TLS library's safe defaults (A00.FR.313/416/320/423)",
        "Basic auth password of 16 to 40 characters (A00.FR.205); 16 to 20 octets in OCPP 1.6",
        "wildcard server certificates refused by default (AllowCSMSTLSWildcards; 1.6 whitepaper §7.7)",
    ],
};

/// OCPP security profile 3: mutual TLS.
pub const OCPP_SECURITY_PROFILE_3: Profile = Profile {
    id: "ocpp-sp3",
    name: "OCPP security profile 3",
    mutual_auth: true,
    notes: &[
        "cipher suites are not pinned here: ocpp-kit uses the TLS library's safe defaults (A00.FR.313/416/320/423)",
        "the station certificate's CN must equal the station identity",
        "sharing a port with profile 2 (optional client auth) is a downgrade risk (A00.FR.002/006)",
    ],
    ..OCPP_SECURITY_PROFILE_2
};

/// `OpenADR` 3: demand response over HTTPS.
pub const OPENADR_3: Profile = Profile {
    id: "openadr-3",
    name: "OpenADR 3",
    source: "OpenADR 3 Definitions §HTTPS/TLS",
    status: Status::Transcribed("openadr src/vtn/tls.rs:3-23,186-212"),
    versions: TLS12_13,
    cipher_suites: &[],
    groups: &[],
    signature_schemes: &[],
    peer_keys: &[],
    mutual_auth: false,
    trust: Trust::CaChain,
    revocation: Revocation::Unspecified,
    max_cert_validity_days: None,
    notes: &[
        "authentication is by bearer token; a client certificate is optional and only a network gate",
        "national profiles (e.g. Fluvius NetFlex NL.2.4/2.5) may tighten this",
    ],
};

/// Every profile this crate ships.
pub const ALL: &[Profile] = &[
    EEBUS_SHIP,
    IEC_62351_3,
    IEEE_2030_5,
    BSI_TR_03116_3,
    BDEW_AS4_SM_PKI,
    OCPP_SECURITY_PROFILE_2,
    OCPP_SECURITY_PROFILE_3,
    OPENADR_3,
];

/// The profile with this [`Profile::id`].
pub fn by_id(id: &str) -> Option<&'static Profile> {
    ALL.iter().find(|p| p.id == id)
}
