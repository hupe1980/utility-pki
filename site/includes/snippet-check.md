```rust
use utility_pki::profiles::BDEW_AS4;
use utility_pki::x509::Certificate;

let cert = Certificate::from_der(&der)?;
for v in BDEW_AS4.check_certificate(&cert).violations() {
    eprintln!("{v}");
}
// 2 URIs in SubjectAltName, exactly 1 required (the AS4 endpoint)
// organisation (O) "SM-Test-PKI-DE", "SM-PKI-DE" required
// extension CertificatePolicies must not be critical
```
