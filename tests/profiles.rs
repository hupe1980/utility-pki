//! The shipped profiles: internal consistency, and the behaviour each sibling relies on.

use utility_pki::profiles::{self, ALL};
use utility_pki::{
    CipherSuite as C, NamedGroup as G, Profile, PublicKey, Session, TlsVersion as V, Violation,
};

fn session(version: V, suite: C, group: G, key: PublicKey, mutual: bool) -> Session {
    Session {
        version,
        cipher_suite: suite,
        group: Some(group),
        signature_scheme: None,
        mutual_auth: mutual,
        peer_key: Some(key),
        peer_cert_validity_days: Some(365),
    }
}

#[test]
fn every_profile_is_internally_consistent() {
    let mut ids: Vec<&str> = ALL.iter().map(|p| p.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), ALL.len(), "profile ids are unique");

    for p in ALL {
        assert!(!p.versions.is_empty(), "{}: at least one version", p.id);
        for s in p.cipher_suites {
            assert!(s.name().is_some(), "{}: {s} has a name", p.id);
            let v = if s.is_tls13() { V::TLS13 } else { V::TLS12 };
            assert!(p.versions.contains(&v), "{}: {s} needs {v}, which the profile does not allow", p.id);
        }
        let mut suites = p.cipher_suites.to_vec();
        suites.sort();
        suites.dedup();
        assert_eq!(suites.len(), p.cipher_suites.len(), "{}: no duplicate suites", p.id);
        assert!(!p.source.is_empty() && !p.name.is_empty());
    }
}

#[test]
fn ship_accepts_what_eebus_offers_and_nothing_else() {
    let ok = session(
        V::TLS12,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        G::SECP256R1,
        PublicKey::Ec(G::SECP256R1),
        true,
    );
    assert!(profiles::EEBUS_SHIP.check(&ok).is_ok());

    let tls13 = Session { version: V::TLS13, cipher_suite: C::TLS_AES_128_GCM_SHA256, ..ok };
    let r = profiles::EEBUS_SHIP.check(&tls13);
    assert!(r.violations().any(|v| v == Violation::Version(V::TLS13)));

    let ccm8 = Session { cipher_suite: C::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, ..ok };
    assert!(profiles::EEBUS_SHIP.check(&ccm8).violations().any(|v| matches!(v, Violation::CipherSuite(_))));

    let one_way = Session { mutual_auth: false, ..ok };
    assert!(profiles::EEBUS_SHIP.check(&one_way).violations().any(|v| v == Violation::MutualAuthMissing));

    let rsa = Session { peer_key: Some(PublicKey::Rsa { bits: 4096 }), ..ok };
    assert!(profiles::EEBUS_SHIP.check(&rsa).violations().any(|v| matches!(v, Violation::PeerKey(_))));
}

#[test]
fn ieee_2030_5_wants_exactly_ccm8_on_p256() {
    let ok = session(
        V::TLS12,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        G::SECP256R1,
        PublicKey::Ec(G::SECP256R1),
        true,
    );
    assert!(profiles::IEEE_2030_5.check(&ok).is_ok());
    let gcm = Session { cipher_suite: C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ..ok };
    assert!(!profiles::IEEE_2030_5.check(&gcm).is_ok());
}

#[test]
fn bdew_as4_requires_brainpool_keys_and_tr_03116_3_does_not() {
    let s = session(
        V::TLS12,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        G::BRAINPOOLP256R1,
        PublicKey::Ec(G::SECP256R1),
        true,
    );
    assert!(profiles::BSI_TR_03116_3.check(&s).is_ok());
    assert!(profiles::BDEW_AS4_SM_PKI.check(&s).violations().any(|v| matches!(v, Violation::PeerKey(_))));
    let bp = Session { peer_key: Some(PublicKey::Ec(G::BRAINPOOLP256R1)), ..s };
    assert!(profiles::BDEW_AS4_SM_PKI.check(&bp).is_ok());
}

#[test]
fn ocpp_does_not_restrict_suites_but_sp3_requires_mutual_tls() {
    let s = session(V::TLS13, C::TLS_AES_256_GCM_SHA384, G::X25519, PublicKey::Rsa { bits: 2048 }, false);
    assert!(profiles::OCPP_SECURITY_PROFILE_2.check(&s).is_ok());
    let r = profiles::OCPP_SECURITY_PROFILE_3.check(&s);
    assert_eq!(r.violations().collect::<Vec<_>>(), vec![Violation::MutualAuthMissing]);
}

#[test]
fn a_tls13_suite_with_tls12_is_caught() {
    let s = session(V::TLS12, C::TLS_AES_128_GCM_SHA256, G::SECP256R1, PublicKey::Ec(G::SECP256R1), true);
    assert!(
        profiles::IEC_62351_3
            .check(&s)
            .violations()
            .any(|v| matches!(v, Violation::SuiteVersionMismatch(..)))
    );
}

#[test]
fn common_suites_for_a_device_under_two_profiles() {
    // A heat pump gateway speaking EEBUS to the house and TR-03116-3 to the market side.
    let mut out = [C(0); 8];
    let n = profiles::EEBUS_SHIP.common_suites(&profiles::BSI_TR_03116_3, &mut out);
    assert_eq!(
        &out[..n],
        &[
            C::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ]
    );
    // EEBUS and IEEE 2030.5 share nothing: CCM_8 is required by one, discouraged by the other.
    assert_eq!(profiles::EEBUS_SHIP.common_suites(&profiles::IEEE_2030_5, &mut out), 0);
}

#[test]
fn lookup_and_suites_per_version() {
    let p: &Profile = profiles::by_id("bsi-tr-03116-3").unwrap();
    assert_eq!(p.suites_for(V::TLS13).count(), 2);
    assert_eq!(p.suites_for(V::TLS12).count(), 4);
    assert!(profiles::by_id("nope").is_none());
}
