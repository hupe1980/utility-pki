//! Print every profile, then check one session against all of them.
//!
//! `cargo run --example profiles`

use utility_pki::profiles::ALL;
use utility_pki::{CipherSuite, NamedGroup, PublicKey, Session, Status, TlsVersion};

fn main() {
    for p in ALL {
        let status = match p.status {
            Status::Verified => "verified".to_owned(),
            Status::Transcribed(from) => format!("transcribed from {from}"),
        };
        println!("{} ({})\n  source: {}\n  status: {status}", p.name, p.id, p.source);
        let versions: Vec<String> = p.versions.iter().map(ToString::to_string).collect();
        println!("  versions: {}", versions.join(", "));
        if p.cipher_suites.is_empty() {
            println!("  suites: not restricted");
        }
        for s in p.cipher_suites {
            println!("  suite: {s}");
        }
        println!("  mutual auth: {}, trust: {:?}, revocation: {:?}", p.mutual_auth, p.trust, p.revocation);
        for n in p.notes {
            println!("  note: {n}");
        }
        println!();
    }

    let session = Session {
        version: TlsVersion::TLS12,
        cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        group: Some(NamedGroup::BRAINPOOLP256R1),
        signature_scheme: None,
        mutual_auth: true,
        peer_key: Some(PublicKey::Ec(NamedGroup::BRAINPOOLP256R1)),
        peer_cert_validity_days: Some(730),
    };
    println!("A TLS 1.2 ECDHE-ECDSA-AES128-GCM session on brainpoolP256r1, mutual, Brainpool key:");
    for p in ALL {
        let report = p.check(&session);
        if report.is_ok() {
            println!("  {:<28} ok", p.name);
        } else {
            let why: Vec<String> = report.violations().map(|v| v.to_string()).collect();
            println!("  {:<28} {}", p.name, why.join("; "));
        }
    }
}
