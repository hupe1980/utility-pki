```rust
use utility_pki::profiles::{BSI_TR_03116_3, EEBUS_SHIP};
use utility_pki::CipherSuite;

let mut both = [CipherSuite(0); 8];
let n = EEBUS_SHIP.common_suites(&BSI_TR_03116_3, &mut both);
// ECDHE-ECDSA AES-128-CBC, AES-128-GCM, AES-256-GCM
```
