```rust
let config = BDEW_AS4.openssl()?;
print!("{config}");
// MinProtocol = TLSv1.2
// CipherString = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:…
// Ciphersuites = TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256
// Groups = brainpoolP256r1tls13:brainpoolP384r1tls13:secp256r1:…
// Options = ServerPreference,NoRenegotiation,EncryptThenMac,ExtendedMasterSecret
```
