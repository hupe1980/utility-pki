//! Print every profile, then audit a typical rustls-style configuration against each.
//!
//! `cargo run --example profiles`

use utility_pki::profiles::ALL;
use utility_pki::{CipherSuite as C, NamedGroup as G, Offer, SignatureScheme as S, TlsVersion as V};

fn list<T: ToString>(items: impl Iterator<Item = T>) -> String {
    let v: Vec<String> = items.map(|i| i.to_string()).collect();
    if v.is_empty() { "not restricted".into() } else { v.join(", ") }
}

fn main() {
    for p in ALL {
        println!("{} ({})", p.name, p.id);
        for s in p.sources {
            println!("  source: {s}");
        }
        for v in p.versions() {
            let Some(r) = p.rules(v) else { continue };
            println!("  {v} ({:?})", r.support);
            println!("    must support: {}", list(r.cipher_suites.required().iter()));
            println!("    suites:       {}", list(r.cipher_suites.iter()));
            println!("    groups:       {}", list(r.groups.iter()));
        }
        println!("  keys: {}", list(p.cert.keys.iter().map(|k| format!("{k:?}"))));
        println!(
            "  mutual auth: {}, revocation: {:?}, Encrypt-then-MAC: {:?}, renegotiation: {:?}, SNI: {:?}",
            p.mutual_auth, p.revocation, p.encrypt_then_mac, p.renegotiation, p.sni
        );
        for n in p.notes {
            println!("  note: {n}");
        }
        println!();
    }

    // What rustls offers by default (aws-lc-rs provider): no CBC, no CCM, no Brainpool.
    let rustls_default = Offer {
        versions: &[V::TLS13, V::TLS12],
        cipher_suites: &[
            C::TLS_AES_256_GCM_SHA384,
            C::TLS_AES_128_GCM_SHA256,
            C::TLS_CHACHA20_POLY1305_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        groups: &[G::X25519, G::SECP256R1, G::SECP384R1],
        signature_schemes: &[
            S::ECDSA_SECP384R1_SHA384,
            S::ECDSA_SECP256R1_SHA256,
            S::ED25519,
            S::RSA_PSS_RSAE_SHA512,
            S::RSA_PSS_RSAE_SHA384,
            S::RSA_PSS_RSAE_SHA256,
            S::RSA_PKCS1_SHA512,
            S::RSA_PKCS1_SHA384,
            S::RSA_PKCS1_SHA256,
        ],
        cert_signature_schemes: &[],
    };
    println!("Auditing a default rustls configuration:");
    for p in ALL {
        let findings: Vec<String> = p.audit(&rustls_default).map(|f| f.to_string()).collect();
        println!("  {} — {} findings", p.name, findings.len());
        for f in findings {
            println!("    {f}");
        }
    }
}
