//! Certificate checks against fixtures from tests/data/gen.sh. Each `as4_bad_*` certificate
//! differs from `as4_ok` in one rule and must yield exactly that one violation
//! (THREAT_MODEL.md SR-008). Test names cite the table each rule comes from.
#![cfg(feature = "x509")]

use utility_pki::profiles::{BDEW_AS4, BSI_TR_02102_2, BSI_TR_03116_3};
use utility_pki::x509::{CertViolation as V, Certificate};
use utility_pki::{
    CertRules, CertSignature, Curve, ExtendedKeyUsage, Extension, KeyUsage, Profile, PublicKey,
};

fn load(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}.der", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn violations(p: &Profile, der: &[u8]) -> Vec<String> {
    let cert = Certificate::from_der(der).unwrap();
    p.check_certificate(&cert).violations().map(|v| format!("{v:?}")).collect()
}

/// The one violation `name` must yield under BDEW AS4, as a `Debug` prefix.
fn only(name: &str, expected: &str) {
    let der = load(name);
    let found = violations(&BDEW_AS4, &der);
    assert_eq!(found.len(), 1, "{name}: expected only {expected}, got {found:?}");
    assert!(found[0].starts_with(expected), "{name}: expected {expected}, got {found:?}");
}

#[test]
fn conforming_market_participant_certificate() {
    let der = load("as4_ok");
    let cert = Certificate::from_der(&der).unwrap();
    let report = BDEW_AS4.check_certificate(&cert);
    assert!(report.is_ok(), "{:?}", report.violations().collect::<Vec<_>>());
    assert!(BSI_TR_03116_3.check_certificate(&cert).is_ok());
    // The facts the session check and AS4 routing need.
    assert_eq!(cert.mp_id(), Some("9900000000003"));
    assert_eq!(cert.endpoint_uri(), Some("https://as4.example.de/msh"));
    assert_eq!(cert.public_key(), Some(PublicKey::Ec(Curve::BrainpoolP256r1)));
    assert_eq!(cert.validity_days(), 730);
    assert_eq!(cert.common_name(), Some("Example.EMT.MAK"));
    assert_eq!(cert.organization(), Some("SM-PKI-DE"));
    assert_eq!(cert.signature(), Some(CertSignature::EcdsaSha256));
    assert_eq!(cert.dns_names().collect::<Vec<_>>(), ["as4.example.de"]);
    assert!(cert.has_key_usage(KeyUsage::DigitalSignature));
    assert!(cert.has_extended_key_usage(ExtendedKeyUsage::ClientAuth));
    assert!(!cert.is_ca());
}

#[test]
fn tr_03116_3_tab_6_key_on_brainpool_p256r1() {
    only("as4_bad_p256", "Key(Ec(P256))");
}

#[test]
fn sr_003_unknown_curve_and_explicit_parameters() {
    only("as4_bad_secp256k1", "UnknownKey");
    only("as4_bad_explicit_params", "ExplicitCurve");
}

#[test]
fn unknown_signature_algorithm_carries_its_oid_sr_003() {
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2) → ecdsa-with-SHA224 (…4.3.1) in both fields.
    let mut der = load("as4_ok");
    let oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let mut patched = 0;
    for at in 0..der.len() - oid.len() {
        if der[at..at + oid.len()] == oid {
            der[at + oid.len() - 1] = 0x01;
            patched += 1;
        }
    }
    assert_eq!(patched, 2);
    let found = violations(&BDEW_AS4, &der);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("UnknownSignature"), "{found:?}");
    let cert = Certificate::from_der(&der).unwrap();
    let msg = BDEW_AS4.check_certificate(&cert).violations().next().unwrap().to_string();
    assert!(msg.contains("1.2.840.10045.4.3.1"), "{msg}");
}

#[test]
fn tr_03116_3_tab_5_certificate_signature() {
    only("as4_bad_sha512_sig", "Signature(EcdsaSha512)");
}

#[test]
fn cp_a_7_1_no_wildcards_sr_004() {
    only("as4_bad_wildcard", "Wildcard(\"*.example.de\")");
    only("as4_bad_wildcard_uri", "Wildcard(\"https://*.example.de/msh\")");
}

#[test]
fn rzu_as4_5_2_exactly_one_endpoint_uri_sr_004() {
    only("as4_bad_two_uris", "UriCount { count: 2, expected: 1 }");
    only("as4_bad_no_uri", "UriCount { count: 0, expected: 1 }");
    let two = load("as4_bad_two_uris");
    assert_eq!(Certificate::from_der(&two).unwrap().endpoint_uri(), None);
}

#[test]
fn tr_03109_4_a_2_key_usage_critical_digital_signature() {
    only("as4_bad_ku_not_critical", "Criticality");
    only("as4_bad_ku_no_ds", "KeyUsageMissing(DigitalSignature)");
}

#[test]
fn tr_03109_4_tab_25_end_entity() {
    only("as4_bad_ca_true", "CaCertificate");
}

#[test]
fn tr_03109_4_tab_26_emt_needs_server_and_client_auth() {
    only("as4_bad_no_client_auth", "ExtendedKeyUsageMissing(ClientAuth)");
}

#[test]
fn tr_03109_4_a_2_no_other_extensions_sr_003() {
    only("as4_bad_aia_extra", "ExtensionNotAllowed");
    let der = load("as4_bad_aia_extra");
    let msg = violations(&BDEW_AS4, &der);
    assert!(msg[0].contains("43, 6, 1, 5, 5, 7, 1, 1"), "{msg:?}");
}

#[test]
fn tr_03109_4_a_2_certificate_policies_not_critical() {
    only("as4_bad_cp_critical", "Criticality");
}

#[test]
fn cp_tab_20_production_pki_only_sr_006() {
    only("as4_bad_test_pki", "Organization { expected: \"SM-PKI-DE\", found: Some(\"SM-Test-PKI-DE\") }");
    let der = load("as4_bad_test_pki");
    let cert = Certificate::from_der(&der).unwrap();
    assert!(!BSI_TR_03116_3.check_certificate(&cert).is_ok());
}

#[test]
fn cp_tab_23_mp_id_in_exactly_one_ou_sr_005() {
    only("as4_bad_two_ou", "OrganizationalUnit { count: 2 }");
    only("as4_bad_no_ou", "OrganizationalUnit { count: 0 }");
    let der = load("as4_bad_two_ou");
    assert_eq!(Certificate::from_der(&der).unwrap().mp_id(), None);
}

#[test]
fn cp_tab_23_common_name_marks_market_communication() {
    only("as4_bad_cn_not_mak", "CommonName");
}

#[test]
fn tr_03109_4_tab_11_two_years() {
    only("as4_bad_validity_1000d", "Validity { days: 1000, max: 731 }");
    // TR-03116-3 alone does not limit validity (it depends on the role).
    let der = load("as4_bad_validity_1000d");
    assert!(BSI_TR_03116_3.check_certificate(&Certificate::from_der(&der).unwrap()).is_ok());
}

#[test]
fn rfc_5280_serial_at_most_20_octets() {
    only("as4_bad_serial_21", "SerialTooLong(21)");
}

#[test]
fn rfc_5280_validity_not_inverted() {
    // OpenSSL refuses to issue it, so swap notBefore and notAfter (two UTCTimes) in place.
    let mut der = load("as4_ok");
    let at = der.windows(4).position(|w| w == [0x30, 0x1E, 0x17, 0x0D]).unwrap() + 4;
    let (nb, na) = (at..at + 13, at + 15..at + 28);
    let before: Vec<u8> = der[nb.clone()].to_vec();
    let after: Vec<u8> = der[na.clone()].to_vec();
    der[nb].copy_from_slice(&after);
    der[na].copy_from_slice(&before);
    assert_eq!(violations(&BDEW_AS4, &der), ["ValidityInverted"]);
}

#[test]
fn rfc_5280_no_duplicate_extensions() {
    // Rename CRLDistributionPoints (2.5.29.31) to a second CertificatePolicies (2.5.29.32).
    let mut der = load("as4_ok");
    let at = der.windows(5).position(|w| w == [0x06, 0x03, 0x55, 0x1D, 0x1F]).unwrap();
    der[at + 4] = 0x20;
    let found = violations(&BDEW_AS4, &der);
    assert!(found.iter().any(|v| v.starts_with("ExtensionDuplicate")), "{found:?}");
    assert!(found.contains(&"ExtensionMissing(CrlDistributionPoints)".to_owned()), "{found:?}");
}

#[test]
fn tr_02102_2_tab_12_and_14() {
    let der = load("tr02102_rsa2048_pkcs1");
    assert_eq!(violations(&BSI_TR_02102_2, &der), ["Signature(RsaPkcs1Sha256)", "Key(Rsa(2048))"]);
    let der = load("tr02102_rsa3072_pss");
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.signature(), Some(CertSignature::RsaPssSha256));
    assert_eq!(cert.public_key(), Some(PublicKey::Rsa(3072)));
    assert!(BSI_TR_02102_2.check_certificate(&cert).is_ok());
}

#[test]
fn rsassa_pss_must_use_one_hash_throughout() {
    // SHA-256 with MGF1-SHA1 and a 20-byte salt is not the consistent RFC 8446 form.
    let der = load("tr02102_pss_mgf1_sha1");
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.signature(), None);
    let found = violations(&BSI_TR_02102_2, &der);
    assert!(found.iter().any(|v| v.starts_with("UnknownSignature")), "{found:?}");
}

#[test]
fn key_usage_must_be_a_der_named_bit_list() {
    // digitalSignature as `03 02 07 80`; `03 02 00 80` carries seven trailing zero bits.
    let mut der = load("as4_ok");
    let at = der.windows(4).position(|w| w == [0x03, 0x02, 0x07, 0x80]).unwrap();
    der[at + 2] = 0x00;
    assert!(Certificate::from_der(&der).is_err());
}

#[test]
fn context_tags_are_not_directory_strings() {
    // The subject CN as [1] (an rfc822Name tag) instead of a string type.
    let mut der = load("as4_ok");
    let cn = b"Example.EMT.MAK";
    let at = der.windows(cn.len()).position(|w| w == cn).unwrap();
    assert!(matches!(der[at - 2], 0x0C | 0x13));
    der[at - 2] = 0x81;
    assert!(Certificate::from_der(&der).is_err());
}

#[test]
fn a_profile_without_certificate_rules_checks_only_the_baseline() {
    let open = Profile { cert: CertRules::ANY, ..BDEW_AS4 };
    let der = load("as4_bad_p256");
    assert!(open.check_certificate(&Certificate::from_der(&der).unwrap()).is_ok());
}

#[test]
fn every_rule_failing_at_once_is_reported_or_truncated_sr_010() {
    // A certificate on an RSA key against a profile wanting the opposite of everything.
    let der = load("tr02102_rsa2048_pkcs1");
    let cert = Certificate::from_der(&der).unwrap();
    let report = BDEW_AS4.check_certificate(&cert);
    assert!(!report.is_ok());
    let n = report.violations().count();
    assert!(n >= 8, "{n}");
    // Requiring every KeyUsage bit adds eight more: past the report's capacity.
    let strict = Profile {
        cert: CertRules {
            key_usage: &[
                KeyUsage::DigitalSignature,
                KeyUsage::NonRepudiation,
                KeyUsage::KeyEncipherment,
                KeyUsage::DataEncipherment,
                KeyUsage::KeyAgreement,
                KeyUsage::KeyCertSign,
                KeyUsage::CrlSign,
                KeyUsage::EncipherOnly,
                KeyUsage::DecipherOnly,
            ],
            ..BDEW_AS4.cert
        },
        ..BDEW_AS4
    };
    let report = strict.check_certificate(&cert);
    assert_eq!(report.violations().count(), utility_pki::x509::CertReport::CAPACITY);
    assert!(report.truncated() && !report.is_ok());
}

#[test]
fn findings_escape_certificate_strings_sr_009() {
    let v = V::Wildcard("*.evil\n[CRIT] forged");
    let s = v.to_string();
    assert!(!s.contains('\n'), "{s}");
    assert!(s.contains("\\u{a}"), "{s}");
}

#[test]
fn strict_der_sr_002() {
    let der = load("as4_ok");
    // Trailing byte.
    let mut t = der.clone();
    t.push(0);
    assert!(Certificate::from_der(&t).is_err());
    // Non-minimal outer length: 0x82 0x01 0x23 → 0x83 0x00 0x01 0x23.
    assert_eq!(der[1], 0x82);
    let mut n = vec![0x30, 0x83, 0x00];
    n.extend_from_slice(&der[2..]);
    assert!(Certificate::from_der(&n).is_err());
    // Indefinite length.
    let mut i = vec![0x30, 0x80];
    i.extend_from_slice(&der[4..]);
    i.extend([0, 0]);
    assert!(Certificate::from_der(&i).is_err());
}

#[test]
fn no_panic_on_hostile_input_sr_001() {
    let der = load("as4_ok");
    // Every truncation and every single-byte corruption.
    for len in 0..der.len() {
        assert!(Certificate::from_der(&der[..len]).is_err());
    }
    for pos in 0..der.len() {
        for x in [0x00, 0x80, 0xFF] {
            let mut d = der.clone();
            d[pos] ^= x;
            if let Ok(c) = Certificate::from_der(&d) {
                for p in utility_pki::profiles::ALL {
                    for v in p.check_certificate(&c).violations() {
                        assert!(!v.to_string().is_empty());
                    }
                }
            }
        }
    }
    // Deep nesting.
    let mut deep = Vec::new();
    for _ in 0..100 {
        deep.splice(0..0, [0x30, 0x80]);
    }
    assert!(Certificate::from_der(&deep).is_err());
    let err = Certificate::from_der(&[0x30]).unwrap_err();
    assert!(err.to_string().contains("at byte"), "{err}");
}

#[test]
fn every_violation_message_names_the_rule() {
    for name in ["as4_bad_p256", "as4_bad_two_uris", "as4_bad_test_pki", "as4_bad_aia_extra"] {
        let der = load(name);
        let cert = Certificate::from_der(&der).unwrap();
        for v in BDEW_AS4.check_certificate(&cert).violations() {
            let s = v.to_string();
            assert!(!s.is_empty() && !s.contains("Some("), "{name}: {s}");
        }
    }
    assert_eq!(Extension::KeyUsage.to_string(), "KeyUsage");
}
