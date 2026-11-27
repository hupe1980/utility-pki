```rust
use utility_pki::profiles::EEBUS_SHIP;

let report = EEBUS_SHIP.check(&session);
for v in report.violations() {
    // "TLS 1.3 is not allowed"
    // "mutual authentication is required"
    eprintln!("{v}");
}
```
