//! The OpenSSL export: names, order, errors and acceptance by a real OpenSSL.

use utility_pki::profiles::{ALL, BDEW_AS4, BSI_TR_02102_2};
use utility_pki::{Allowed, CipherSuite as C, Profile, Unsupported, VersionRules};

#[test]
fn bdew_as4_lines() {
    let c = BDEW_AS4.openssl().unwrap();
    assert_eq!(c.min_protocol().to_string(), "TLSv1.2");
    assert_eq!(c.max_protocol().to_string(), "TLSv1.3");
    // AEAD before CBC, required before optional within each.
    assert_eq!(
        c.cipher_string().to_string(),
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384"
    );
    assert_eq!(
        c.ciphersuites().to_string(),
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256"
    );
    // Required of both versions first, then optional; each once (secp256r1 is in both).
    assert_eq!(
        c.groups().to_string(),
        "brainpoolP256r1tls13:brainpoolP384r1tls13:secp256r1:brainpoolP256r1:brainpoolP384r1:\
         brainpoolP512r1tls13:secp384r1:brainpoolP512r1"
    );
    assert_eq!(
        c.signature_algorithms().to_string(),
        "ecdsa_brainpoolP256r1tls13_sha256:ecdsa_brainpoolP384r1tls13_sha384:ecdsa_brainpoolP512r1tls13_sha512:\
         ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512"
    );
    assert_eq!(
        c.options().to_string(),
        "ServerPreference,NoRenegotiation,EncryptThenMac,ExtendedMasterSecret"
    );
    let text = c.to_string();
    assert!(text.starts_with("# BDEW AS4 (utility-pki)\nMinProtocol = TLSv1.2\n"), "{text}");
    assert!(
        text.ends_with("Options = ServerPreference,NoRenegotiation,EncryptThenMac,ExtendedMasterSecret\n"),
        "{text}"
    );
}

#[test]
fn tr_02102_2_allows_renegotiation_per_rfc_5746() {
    let c = BSI_TR_02102_2.openssl().unwrap();
    assert_eq!(c.options().to_string(), "ServerPreference,EncryptThenMac,ExtendedMasterSecret");
    assert!(c.cipher_string().to_string().starts_with("ECDHE-ECDSA-AES128-GCM-SHA256:"));
}

#[test]
fn unsupported_items_fail_the_export_sr_007() {
    const ODD: Profile = Profile {
        tls13: Some(VersionRules {
            cipher_suites: Allowed::Only { required: &[C(0x1234)], optional: &[] },
            ..match BDEW_AS4.tls13 {
                Some(r) => r,
                None => panic!(),
            }
        }),
        ..BDEW_AS4
    };
    let err = ODD.openssl().unwrap_err();
    assert_eq!(err, Unsupported::CipherSuite(C(0x1234)));
    assert!(err.to_string().contains("0x1234"));
}

#[test]
fn free_text_cannot_inject_directives_sr_007() {
    let evil = Profile { name: "Evil\nCipherString = NULL\r\n", ..BDEW_AS4 };
    let text = evil.openssl().unwrap().to_string();
    assert!(text.lines().all(|l| !l.starts_with("CipherString = NULL")), "{text}");
    assert_eq!(text.lines().filter(|l| l.starts_with("CipherString")).count(), 1);
}

#[test]
fn a_tls12_only_profile_has_no_tls13_lines() {
    let only12 = Profile { tls13: None, ..BDEW_AS4 };
    let text = only12.openssl().unwrap().to_string();
    assert!(text.contains("MaxProtocol = TLSv1.2\n"), "{text}");
    assert!(!text.contains("Ciphersuites"), "{text}");
    assert!(!text.contains("tls13"), "{text}");
}

#[test]
fn a_profile_without_versions_does_not_export() {
    let none = Profile { tls12: None, tls13: None, ..BDEW_AS4 };
    assert_eq!(none.openssl().unwrap_err(), Unsupported::NoVersion);
}

#[test]
fn every_shipped_profile_exports() {
    for p in ALL {
        let c = p.openssl().unwrap();
        assert!(!c.to_string().is_empty(), "{}", p.id);
    }
}

/// Every name is accepted by a local OpenSSL ≥ 3.2. `SSL_CONF_cmd` rejects an
/// unknown name before connecting, so a refused connection means all names were accepted.
/// Run with `just openssl`.
#[test]
#[ignore = "needs OpenSSL >= 3.2 on the PATH; run with `just openssl`"]
fn local_openssl_accepts_every_name() {
    for p in ALL {
        let c = p.openssl().unwrap();
        let args = [
            ("-min_protocol", c.min_protocol().to_string()),
            ("-max_protocol", c.max_protocol().to_string()),
            ("-cipher", c.cipher_string().to_string()),
            ("-ciphersuites", c.ciphersuites().to_string()),
            ("-groups", c.groups().to_string()),
            ("-sigalgs", c.signature_algorithms().to_string()),
        ];
        for (flag, value) in args {
            let out = std::process::Command::new("openssl")
                .args(["s_client", flag, &value, "-connect", "127.0.0.1:1"])
                .stdin(std::process::Stdio::null())
                .output()
                .expect("openssl on the PATH");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                !err.contains("SSL_CONF_cmd")
                    && !err.contains("Error setting")
                    && !err.contains("Error with command"),
                "{}: {flag} {value}: {err}",
                p.id
            );
        }
    }
}

/// The IANA → OpenSSL table, as listed by `openssl ciphers -V -stdname` (4.1.0).
#[test]
fn openssl_names_are_pinned() {
    let table = [
        (0x1301, "TLS_AES_128_GCM_SHA256"),
        (0x1302, "TLS_AES_256_GCM_SHA384"),
        (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
        (0x1304, "TLS_AES_128_CCM_SHA256"),
        (0x1305, "TLS_AES_128_CCM_8_SHA256"),
        (0x0067, "DHE-RSA-AES128-SHA256"),
        (0x006B, "DHE-RSA-AES256-SHA256"),
        (0x009C, "AES128-GCM-SHA256"),
        (0x009D, "AES256-GCM-SHA384"),
        (0x009E, "DHE-RSA-AES128-GCM-SHA256"),
        (0x009F, "DHE-RSA-AES256-GCM-SHA384"),
        (0xC023, "ECDHE-ECDSA-AES128-SHA256"),
        (0xC024, "ECDHE-ECDSA-AES256-SHA384"),
        (0xC027, "ECDHE-RSA-AES128-SHA256"),
        (0xC028, "ECDHE-RSA-AES256-SHA384"),
        (0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256"),
        (0xC02C, "ECDHE-ECDSA-AES256-GCM-SHA384"),
        (0xC02F, "ECDHE-RSA-AES128-GCM-SHA256"),
        (0xC030, "ECDHE-RSA-AES256-GCM-SHA384"),
        (0xC09E, "DHE-RSA-AES128-CCM"),
        (0xC09F, "DHE-RSA-AES256-CCM"),
        (0xC0AC, "ECDHE-ECDSA-AES128-CCM"),
        (0xC0AD, "ECDHE-ECDSA-AES256-CCM"),
        (0xC0AE, "ECDHE-ECDSA-AES128-CCM8"),
        (0xC0AF, "ECDHE-ECDSA-AES256-CCM8"),
        (0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305"),
        (0xCCA9, "ECDHE-ECDSA-CHACHA20-POLY1305"),
    ];
    for (code, name) in table {
        assert_eq!(C(code).openssl_name(), Some(name), "0x{code:04x}");
    }
    assert_eq!(C(0x1234).openssl_name(), None);
    // Every suite in every shipped profile has a name (the export depends on it).
    for p in ALL {
        for v in p.versions() {
            for s in p.rules(v).unwrap().cipher_suites.iter() {
                assert!(s.openssl_name().is_some(), "{}: {s}", p.id);
            }
        }
    }
}
