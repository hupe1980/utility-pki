//! Check a DER certificate against every profile and print its facts.
//!
//! `cargo run --example certificate --features x509 -- tests/data/as4_ok.der`
//! (convert PEM first: `openssl x509 -in cert.pem -outform DER -out cert.der`)

use utility_pki::profiles::ALL;
use utility_pki::x509::Certificate;

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "tests/data/as4_ok.der".into());
    let der = match std::fs::read(&path) {
        Ok(der) => der,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(2);
        }
    };
    let cert = match Certificate::from_der(&der) {
        Ok(cert) => cert,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        }
    };
    let key = cert.public_key().map_or_else(|| "unsupported".into(), |k| k.to_string());
    println!("{path}");
    println!("  key: {key}, valid {} days", cert.validity_days());
    println!("  CN: {:?}, O: {:?}, MP-ID (OU): {:?}", cert.common_name(), cert.organization(), cert.mp_id());
    println!("  endpoint URI: {:?}", cert.endpoint_uri());
    for p in ALL {
        let report = p.check_certificate(&cert);
        if report.is_ok() {
            println!("  {:<16} ok", p.name);
            continue;
        }
        println!("  {}:", p.name);
        for v in report.violations() {
            println!("    {v}");
        }
        if report.truncated() {
            println!("    … and more");
        }
    }
}
