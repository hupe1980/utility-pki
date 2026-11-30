//! The shipped profiles against their primary texts, and the check and audit behaviour.

use utility_pki::profiles::{self, ALL, BDEW_AS4, BSI_TR_02102_2, BSI_TR_03116_3};
use utility_pki::{
    CipherSuite as C, Curve, Finding, Item, Level, NamedGroup as G, Offer, PublicKey, Session,
    SignatureScheme as S, TlsVersion as V, Violation,
};

/// A TLS 1.2 session that satisfies TR-03116-3 and BDEW AS4.
fn sm_pki_session() -> Session {
    Session {
        group: Some(G::BRAINPOOLP256R1),
        signature_scheme: Some(S::ECDSA_SECP256R1_SHA256),
        mutual_auth: true,
        peer_key: Some(PublicKey::Ec(Curve::BrainpoolP256r1)),
        peer_cert_validity_days: Some(730),
        ..Session::new(V::TLS12, C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    }
}

fn violations(p: &utility_pki::Profile, s: &Session) -> Vec<Violation> {
    p.check(s).violations().collect()
}

#[test]
fn every_profile_is_internally_consistent() {
    let mut ids: Vec<&str> = ALL.iter().map(|p| p.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), ALL.len(), "profile ids are unique");

    for p in ALL {
        assert!(!p.sources.is_empty() && !p.name.is_empty(), "{}: cites its sources", p.id);
        assert!(p.versions().count() > 0, "{}: allows a version", p.id);
        for v in p.versions() {
            let r = p.rules(v).unwrap();
            for s in r.cipher_suites.iter() {
                assert!(s.name().is_some(), "{}: {s} has a name", p.id);
                assert_eq!(s.is_tls13(), v == V::TLS13, "{}: {s} belongs to {v}", p.id);
            }
            for g in r.groups.iter() {
                // RFC 8446 §4.2.7 retires 26–28 for TLS 1.3; RFC 8734 defines 31–33 for it only.
                let tls12_only = matches!(g.0, 26..=28);
                let tls13_only = matches!(g.0, 31..=33);
                assert!(!(v == V::TLS13 && tls12_only), "{}: {g} is not a TLS 1.3 group", p.id);
                assert!(!(v == V::TLS12 && tls13_only), "{}: {g} is not a TLS 1.2 group", p.id);
            }
            let mut all: Vec<_> = r.cipher_suites.iter().collect();
            all.sort();
            all.dedup();
            assert_eq!(all.len(), r.cipher_suites.iter().count(), "{}: no duplicate suites", p.id);
        }
    }
}

#[test]
fn tr_03116_3_tables_7_to_16() {
    let p = BSI_TR_03116_3;
    let t12 = p.tls12.unwrap();
    let t13 = p.tls13.unwrap();
    assert_eq!(t12.support, Level::Must);
    assert_eq!(t13.support, Level::Should);
    assert_eq!(
        t12.cipher_suites.required(),
        &[C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]
    );
    assert_eq!(t12.cipher_suites.iter().count(), 4);
    assert_eq!(t12.groups.required(), &[G::SECP256R1, G::BRAINPOOLP256R1, G::BRAINPOOLP384R1]);
    assert_eq!(t13.cipher_suites.required(), &[C::TLS_AES_128_GCM_SHA256]);
    assert!(t13.cipher_suites.allows(&C::TLS_AES_128_CCM_SHA256));
    assert!(!t13.cipher_suites.allows(&C::TLS_CHACHA20_POLY1305_SHA256));
    assert_eq!(t13.groups.required(), &[G::BRAINPOOLP256R1_TLS13, G::BRAINPOOLP384R1_TLS13, G::SECP256R1]);
    assert_eq!(t13.signature_schemes.iter().count(), 5);
    assert!(!t13.cert_signature_schemes.allows(&S::ECDSA_SECP256R1_SHA256), "Tab. 16: brainpool only");
    assert!(p.mutual_auth);
    assert_eq!(p.max_session_lifetime.unwrap().as_secs(), 48 * 3600);
    assert_eq!(p.renegotiation, Level::MustNot);
    assert_eq!(p.early_data, Level::MustNot);
}

#[test]
fn as4_makes_recommended_suites_mandatory_and_requires_sni() {
    let t12 = BDEW_AS4.tls12.unwrap();
    assert_eq!(t12.cipher_suites.required().len(), 4);
    assert_eq!(BDEW_AS4.tls13.unwrap().cipher_suites.required().len(), 3);
    // Everything else is TR-03116-3.
    assert_eq!(t12.groups, BSI_TR_03116_3.tls12.unwrap().groups);
    assert_eq!(BDEW_AS4.cert.keys, BSI_TR_03116_3.cert.keys);
    assert_eq!(BDEW_AS4.sni, Level::Must);
    assert_eq!(BSI_TR_03116_3.sni, Level::May);
    assert_eq!(BDEW_AS4.cert.max_validity_days, Some(731));
}

#[test]
fn a_conforming_sm_pki_session_passes() {
    let s = sm_pki_session();
    assert_eq!(violations(&BSI_TR_03116_3, &s), vec![]);
    assert_eq!(violations(&BDEW_AS4, &s), vec![]);
    let tls13 = Session {
        group: Some(G::BRAINPOOLP256R1_TLS13),
        signature_scheme: Some(S::ECDSA_BRAINPOOLP256R1TLS13_SHA256),
        ..Session { version: V::TLS13, cipher_suite: C::TLS_AES_128_GCM_SHA256, ..s }
    };
    assert_eq!(violations(&BDEW_AS4, &tls13), vec![]);
}

#[test]
fn sm_pki_rejects_nist_keys_rsa_suites_and_one_way_tls() {
    let s = sm_pki_session();
    let p256 = Session { peer_key: Some(PublicKey::Ec(Curve::P256)), ..s };
    assert_eq!(violations(&BSI_TR_03116_3, &p256), vec![Violation::PeerKey(PublicKey::Ec(Curve::P256))]);

    let rsa = Session { cipher_suite: C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ..s };
    assert_eq!(
        violations(&BDEW_AS4, &rsa),
        vec![Violation::CipherSuite(C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)]
    );

    let one_way = Session { mutual_auth: false, ..s };
    assert_eq!(violations(&BDEW_AS4, &one_way), vec![Violation::MutualAuthMissing]);

    let long = Session { peer_cert_validity_days: Some(1096), ..s };
    assert_eq!(violations(&BDEW_AS4, &long), vec![Violation::CertValidity { days: 1096, max: 731 }]);
}

#[test]
fn groups_are_checked_per_version() {
    // The TLS 1.2 brainpool code point in a TLS 1.3 session, and the reverse.
    let s = sm_pki_session();
    let wrong13 =
        Session { version: V::TLS13, cipher_suite: C::TLS_AES_128_GCM_SHA256, signature_scheme: None, ..s };
    assert_eq!(violations(&BSI_TR_03116_3, &wrong13), vec![Violation::Group(G::BRAINPOOLP256R1)]);
    let wrong12 = Session { group: Some(G::BRAINPOOLP256R1_TLS13), ..s };
    assert_eq!(violations(&BSI_TR_03116_3, &wrong12), vec![Violation::Group(G::BRAINPOOLP256R1_TLS13)]);
}

#[test]
fn cbc_needs_encrypt_then_mac() {
    let cbc = Session { cipher_suite: C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ..sm_pki_session() };
    assert_eq!(violations(&BDEW_AS4, &cbc), vec![Violation::EncryptThenMacMissing]);
    let etm = Session { encrypt_then_mac: Some(true), ..cbc };
    assert_eq!(violations(&BDEW_AS4, &etm), vec![]);
}

#[test]
fn unreported_values_never_pass() {
    let bare =
        Session { mutual_auth: true, ..Session::new(V::TLS12, C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) };
    assert_eq!(violations(&BDEW_AS4, &bare), vec![Violation::GroupUnknown, Violation::PeerKeyUnknown]);
}

#[test]
fn old_versions_and_mismatched_suites() {
    let s = sm_pki_session();
    let tls11 = Session { version: V(0x0302), ..s };
    assert_eq!(violations(&BSI_TR_02102_2, &tls11), vec![Violation::Version(V(0x0302))]);
    let mismatch = Session { cipher_suite: C::TLS_AES_128_GCM_SHA256, ..s };
    assert!(
        violations(&BDEW_AS4, &mismatch)
            .contains(&Violation::SuiteVersionMismatch(C::TLS_AES_128_GCM_SHA256, V::TLS12))
    );
}

#[test]
fn tr_02102_2_baseline() {
    let s = Session {
        group: Some(G::SECP384R1),
        peer_key: Some(PublicKey::Rsa(3072)),
        ..Session::new(V::TLS13, C::TLS_AES_256_GCM_SHA384)
    };
    assert!(BSI_TR_02102_2.check(&s).is_ok());
    // Tab. 14: RSA below 3000 bits; Tab. 10/13: no X25519, no ChaCha20.
    let weak = Session { peer_key: Some(PublicKey::Rsa(2048)), group: Some(G::X25519), ..s };
    assert_eq!(
        violations(&BSI_TR_02102_2, &weak),
        vec![Violation::Group(G::X25519), Violation::PeerKey(PublicKey::Rsa(2048))]
    );
    let chacha = Session { cipher_suite: C::TLS_CHACHA20_POLY1305_SHA256, ..s };
    assert!(!BSI_TR_02102_2.check(&chacha).is_ok());
    // Recommendations only: nothing is mandatory to offer.
    assert_eq!(BSI_TR_02102_2.tls13.unwrap().cipher_suites.required(), &[]);
}

#[test]
fn audit_reports_missing_and_forbidden_items() {
    let offer = Offer {
        versions: &[V::TLS12, V::TLS13],
        cipher_suites: &[
            C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            C::TLS_AES_128_GCM_SHA256,
            C::TLS_CHACHA20_POLY1305_SHA256,
        ],
        groups: &[
            G::X25519,
            G::SECP256R1,
            G::BRAINPOOLP256R1,
            G::BRAINPOOLP384R1,
            G::BRAINPOOLP256R1_TLS13,
            G::BRAINPOOLP384R1_TLS13,
        ],
        signature_schemes: &[
            S::ECDSA_SECP256R1_SHA256,
            S::ECDSA_SECP384R1_SHA384,
            S::ECDSA_SECP521R1_SHA512,
            S::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            S::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            S::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
        ],
        cert_signature_schemes: &[],
    };
    let findings: Vec<Finding> = BSI_TR_03116_3.audit(&offer).collect();
    assert_eq!(
        findings,
        vec![
            Finding::NotAllowed(Item::CipherSuite(C::TLS_CHACHA20_POLY1305_SHA256)),
            Finding::NotAllowed(Item::Group(G::X25519)),
            // Tab. 9 wants ECDSA-SHA512 in TLS 1.2; Tab. 15 has no P-521 scheme for TLS 1.3.
            Finding::NotAllowedWith(Item::SignatureScheme(S::ECDSA_SECP521R1_SHA512), V::TLS13),
            // The defaulted certificate list: Tab. 16 allows only Brainpool in TLS 1.3.
            Finding::NotAllowedWith(Item::CertSignatureScheme(S::ECDSA_SECP256R1_SHA256), V::TLS13),
            Finding::NotAllowedWith(Item::CertSignatureScheme(S::ECDSA_SECP384R1_SHA384), V::TLS13),
        ]
    );
    // With a TLS 1.3 certificate list of Brainpool only, the certificate conflicts go away.
    let split = Offer {
        cert_signature_schemes: &[
            S::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            S::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            S::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            S::ECDSA_SECP256R1_SHA256,
            S::ECDSA_SECP384R1_SHA384,
            S::ECDSA_SECP521R1_SHA512,
        ],
        ..offer
    };
    let cert: Vec<Finding> = BSI_TR_03116_3
        .audit(&split)
        .filter(|f| matches!(f, Finding::NotAllowedWith(Item::CertSignatureScheme(_), _)))
        .collect();
    assert_eq!(cert.len(), 3, "{cert:?}");

    // The same offer under AS4 also lacks the suites AS4 makes mandatory.
    let as4: Vec<Finding> = BDEW_AS4.audit(&offer).collect();
    for missing in [
        C::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        C::TLS_AES_256_GCM_SHA384,
        C::TLS_AES_128_CCM_SHA256,
    ] {
        assert!(as4.contains(&Finding::Missing(Item::CipherSuite(missing))), "{missing}");
    }

    // TLS 1.2 is mandatory; TLS 1.0 is not allowed.
    let old = Offer { versions: &[V(0x0301), V::TLS13], ..offer };
    let f: Vec<Finding> = BSI_TR_03116_3.audit(&old).collect();
    assert!(f.contains(&Finding::Missing(Item::Version(V::TLS12))));
    assert!(f.contains(&Finding::NotAllowed(Item::Version(V(0x0301)))));
}

#[test]
fn audit_reports_a_shared_required_group_once() {
    let offer = Offer { versions: &[V::TLS12, V::TLS13], ..Offer::default() };
    let p256 =
        BSI_TR_03116_3.audit(&offer).filter(|f| *f == Finding::Missing(Item::Group(G::SECP256R1))).count();
    assert_eq!(p256, 1);
}

#[test]
fn curves_from_certificate_oids() {
    assert_eq!(
        Curve::from_oid(&[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07]),
        Some(Curve::BrainpoolP256r1)
    );
    assert_eq!(Curve::from_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]), Some(Curve::P256));
    assert_eq!(Curve::from_oid(&[0x2B, 0x65, 0x70]), None);
}

#[test]
fn lookup() {
    assert_eq!(profiles::by_id("bdew-as4").unwrap().name, "BDEW AS4");
    assert!(profiles::by_id("nope").is_none());
}

#[test]
fn audit_reports_a_disallowed_signature_once() {
    let offer = Offer {
        versions: &[V::TLS12],
        signature_schemes: &[S::ECDSA_SECP256R1_SHA256, S::ED25519],
        ..Offer::default()
    };
    let ed: Vec<Finding> =
        BSI_TR_03116_3.audit(&offer).filter(|f| format!("{f}").contains("ed25519")).collect();
    assert_eq!(ed, [Finding::NotAllowed(Item::SignatureScheme(S::ED25519))]);
    // An explicit certificate list is its own list.
    let explicit = Offer { cert_signature_schemes: &[S::ED25519], ..offer };
    let ed = BSI_TR_03116_3.audit(&explicit).filter(|f| format!("{f}").contains("ed25519")).count();
    assert_eq!(ed, 2);
    // A defaulted certificate list is still judged by the certificate rules (Tab. 16).
    let tls13_nist =
        Offer { versions: &[V::TLS13], signature_schemes: &[S::ECDSA_SECP256R1_SHA256], ..Offer::default() };
    assert!(
        BSI_TR_03116_3
            .audit(&tls13_nist)
            .any(|f| f == Finding::NotAllowed(Item::CertSignatureScheme(S::ECDSA_SECP256R1_SHA256)))
    );
    // Required certificate schemes are still checked against the defaulted list.
    let tls13 =
        Offer { versions: &[V::TLS13], signature_schemes: &[S::ECDSA_SECP256R1_SHA256], ..Offer::default() };
    assert!(
        BSI_TR_03116_3
            .audit(&tls13)
            .any(|f| f == Finding::Missing(Item::CertSignatureScheme(S::ECDSA_BRAINPOOLP256R1TLS13_SHA256)))
    );
}
