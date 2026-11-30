//! THREAT_MODEL.md SR-001: the DER reader never panics on any input, and neither do the
//! checks and the finding messages built on it.
#![no_main]

use core::fmt::Write;

use libfuzzer_sys::fuzz_target;
use utility_pki::profiles::ALL;
use utility_pki::x509::Certificate;

fuzz_target!(|data: &[u8]| {
    let mut sink = String::new();
    match Certificate::from_der(data) {
        Err(e) => {
            let _ = write!(sink, "{e}");
        }
        Ok(cert) => {
            let _ = (cert.public_key(), cert.signature(), cert.validity_days(), cert.mp_id());
            let _ = (cert.endpoint_uri(), cert.common_name(), cert.organization(), cert.is_ca());
            for name in cert.dns_names().chain(cert.uris()) {
                sink.push_str(name);
            }
            for p in ALL {
                let report = p.check_certificate(&cert);
                for v in report.violations() {
                    let _ = write!(sink, "{v}");
                }
            }
        }
    }
});
