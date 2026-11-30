//! TLS identifiers from the IANA registries: protocol versions, cipher suites, named
//! groups and signature schemes. Each is a newtype over its wire value, so an unknown
//! code from a peer is representable and simply has no name.

use core::fmt;

macro_rules! registry {
    (
        $(#[$meta:meta])*
        $name:ident($repr:ty) {
            $( $(#[$cmeta:meta])* $konst:ident = $value:literal => $label:literal, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub $repr);

        impl $name {
            $( $(#[$cmeta])* pub const $konst: Self = Self($value); )*

            /// The IANA name, if this crate knows the value.
            pub const fn name(self) -> Option<&'static str> {
                match self.0 {
                    $( $value => Some($label), )*
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.name() {
                    Some(n) => f.write_str(n),
                    None => write!(f, "0x{:04x}", self.0),
                }
            }
        }
    };
}

registry! {
    /// A TLS protocol version.
    TlsVersion(u16) {
        /// TLS 1.2 (RFC 5246).
        TLS12 = 0x0303 => "TLS 1.2",
        /// TLS 1.3 (RFC 8446).
        TLS13 = 0x0304 => "TLS 1.3",
    }
}

registry! {
    /// A cipher suite (IANA "TLS Cipher Suites").
    CipherSuite(u16) {
        /// TLS 1.3.
        TLS_AES_128_GCM_SHA256 = 0x1301 => "TLS_AES_128_GCM_SHA256",
        /// TLS 1.3.
        TLS_AES_256_GCM_SHA384 = 0x1302 => "TLS_AES_256_GCM_SHA384",
        /// TLS 1.3.
        TLS_CHACHA20_POLY1305_SHA256 = 0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        /// TLS 1.3.
        TLS_AES_128_CCM_SHA256 = 0x1304 => "TLS_AES_128_CCM_SHA256",
        /// TLS 1.3.
        TLS_AES_128_CCM_8_SHA256 = 0x1305 => "TLS_AES_128_CCM_8_SHA256",
        /// TLS 1.2, static RSA key exchange (no forward secrecy).
        TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        /// TLS 1.2, static RSA key exchange (no forward secrecy).
        TLS_RSA_WITH_AES_256_GCM_SHA384 = 0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 = 0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 = 0x006B => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 = 0x009E => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 = 0x009F => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 = 0xC023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 = 0xC024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        /// TLS 1.2.
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        /// TLS 1.2.
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 = 0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        /// TLS 1.2.
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        /// TLS 1.2.
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_128_CCM = 0xC09E => "TLS_DHE_RSA_WITH_AES_128_CCM",
        /// TLS 1.2.
        TLS_DHE_RSA_WITH_AES_256_CCM = 0xC09F => "TLS_DHE_RSA_WITH_AES_256_CCM",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM = 0xC0AC => "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM = 0xC0AD => "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 = 0xC0AE => "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 = 0xC0AF => "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        /// TLS 1.2.
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        /// TLS 1.2.
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    }
}

impl CipherSuite {
    /// Whether this is a TLS 1.3 suite (`0x13xx`). TLS 1.3 suites do not name the key
    /// exchange or the certificate type; groups and signature schemes do.
    pub const fn is_tls13(self) -> bool {
        self.0 >> 8 == 0x13
    }

    /// The name OpenSSL uses: for TLS 1.2 its own name (`ECDHE-ECDSA-AES128-GCM-SHA256`),
    /// for TLS 1.3 the IANA name. `None` if this crate has no verified OpenSSL name.
    ///
    /// Verified against `openssl ciphers -V -stdname` of OpenSSL 4.1.0.
    pub const fn openssl_name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x1301..=0x1305 => match self.name() {
                Some(n) => return Some(n),
                None => return None,
            },
            0x0067 => "DHE-RSA-AES128-SHA256",
            0x009C => "AES128-GCM-SHA256",
            0x009D => "AES256-GCM-SHA384",
            0x006B => "DHE-RSA-AES256-SHA256",
            0x009E => "DHE-RSA-AES128-GCM-SHA256",
            0x009F => "DHE-RSA-AES256-GCM-SHA384",
            0xC023 => "ECDHE-ECDSA-AES128-SHA256",
            0xC024 => "ECDHE-ECDSA-AES256-SHA384",
            0xC027 => "ECDHE-RSA-AES128-SHA256",
            0xC028 => "ECDHE-RSA-AES256-SHA384",
            0xC02B => "ECDHE-ECDSA-AES128-GCM-SHA256",
            0xC02C => "ECDHE-ECDSA-AES256-GCM-SHA384",
            0xC02F => "ECDHE-RSA-AES128-GCM-SHA256",
            0xC030 => "ECDHE-RSA-AES256-GCM-SHA384",
            0xC09E => "DHE-RSA-AES128-CCM",
            0xC09F => "DHE-RSA-AES256-CCM",
            0xC0AC => "ECDHE-ECDSA-AES128-CCM",
            0xC0AD => "ECDHE-ECDSA-AES256-CCM",
            0xC0AE => "ECDHE-ECDSA-AES128-CCM8",
            0xC0AF => "ECDHE-ECDSA-AES256-CCM8",
            0xCCA8 => "ECDHE-RSA-CHACHA20-POLY1305",
            0xCCA9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
            _ => return None,
        })
    }

    /// Whether this is a TLS 1.2 suite with CBC encryption and an HMAC, the case
    /// Encrypt-then-MAC (RFC 7366) exists for.
    pub const fn is_cbc(self) -> bool {
        matches!(self.0, 0x0067 | 0x006B | 0xC023 | 0xC024 | 0xC027 | 0xC028)
    }
}

registry! {
    /// A named group for key exchange (IANA "TLS Supported Groups").
    NamedGroup(u16) {
        /// NIST P-256.
        SECP256R1 = 0x0017 => "secp256r1",
        /// NIST P-384.
        SECP384R1 = 0x0018 => "secp384r1",
        /// NIST P-521.
        SECP521R1 = 0x0019 => "secp521r1",
        /// Brainpool P-256 (TLS 1.2, RFC 7027).
        BRAINPOOLP256R1 = 0x001A => "brainpoolP256r1",
        /// Brainpool P-384 (TLS 1.2, RFC 7027).
        BRAINPOOLP384R1 = 0x001B => "brainpoolP384r1",
        /// Brainpool P-512 (TLS 1.2, RFC 7027).
        BRAINPOOLP512R1 = 0x001C => "brainpoolP512r1",
        /// X25519.
        X25519 = 0x001D => "x25519",
        /// X448.
        X448 = 0x001E => "x448",
        /// Brainpool P-256 for TLS 1.3 (RFC 8734).
        BRAINPOOLP256R1_TLS13 = 0x001F => "brainpoolP256r1tls13",
        /// Brainpool P-384 for TLS 1.3 (RFC 8734).
        BRAINPOOLP384R1_TLS13 = 0x0020 => "brainpoolP384r1tls13",
        /// Brainpool P-512 for TLS 1.3 (RFC 8734).
        BRAINPOOLP512R1_TLS13 = 0x0021 => "brainpoolP512r1tls13",
        /// Finite-field Diffie-Hellman, 2048 bit (RFC 7919).
        FFDHE2048 = 0x0100 => "ffdhe2048",
        /// Finite-field Diffie-Hellman, 3072 bit (RFC 7919).
        FFDHE3072 = 0x0101 => "ffdhe3072",
        /// Finite-field Diffie-Hellman, 4096 bit (RFC 7919).
        FFDHE4096 = 0x0102 => "ffdhe4096",
    }
}

registry! {
    /// A signature scheme (IANA "TLS `SignatureScheme`").
    SignatureScheme(u16) {
        /// RSASSA-PKCS1-v1_5 with SHA-256.
        RSA_PKCS1_SHA256 = 0x0401 => "rsa_pkcs1_sha256",
        /// RSASSA-PKCS1-v1_5 with SHA-384.
        RSA_PKCS1_SHA384 = 0x0501 => "rsa_pkcs1_sha384",
        /// RSASSA-PKCS1-v1_5 with SHA-512.
        RSA_PKCS1_SHA512 = 0x0601 => "rsa_pkcs1_sha512",
        /// ECDSA on P-256 with SHA-256. In TLS 1.2 this code means ECDSA with SHA-256 on
        /// any curve (RFC 5246 `{sha256, ecdsa}`).
        ECDSA_SECP256R1_SHA256 = 0x0403 => "ecdsa_secp256r1_sha256",
        /// ECDSA on P-384 with SHA-384. In TLS 1.2: ECDSA with SHA-384 on any curve.
        ECDSA_SECP384R1_SHA384 = 0x0503 => "ecdsa_secp384r1_sha384",
        /// ECDSA on P-521 with SHA-512. In TLS 1.2: ECDSA with SHA-512 on any curve.
        ECDSA_SECP521R1_SHA512 = 0x0603 => "ecdsa_secp521r1_sha512",
        /// RSASSA-PSS (rsaEncryption key) with SHA-256.
        RSA_PSS_RSAE_SHA256 = 0x0804 => "rsa_pss_rsae_sha256",
        /// RSASSA-PSS (rsaEncryption key) with SHA-384.
        RSA_PSS_RSAE_SHA384 = 0x0805 => "rsa_pss_rsae_sha384",
        /// RSASSA-PSS (rsaEncryption key) with SHA-512.
        RSA_PSS_RSAE_SHA512 = 0x0806 => "rsa_pss_rsae_sha512",
        /// Ed25519.
        ED25519 = 0x0807 => "ed25519",
        /// RSASSA-PSS (RSASSA-PSS key) with SHA-256.
        RSA_PSS_PSS_SHA256 = 0x0809 => "rsa_pss_pss_sha256",
        /// RSASSA-PSS (RSASSA-PSS key) with SHA-384.
        RSA_PSS_PSS_SHA384 = 0x080A => "rsa_pss_pss_sha384",
        /// RSASSA-PSS (RSASSA-PSS key) with SHA-512.
        RSA_PSS_PSS_SHA512 = 0x080B => "rsa_pss_pss_sha512",
        /// ECDSA on brainpoolP256r1 with SHA-256, TLS 1.3 (RFC 8734).
        ECDSA_BRAINPOOLP256R1TLS13_SHA256 = 0x081A => "ecdsa_brainpoolP256r1tls13_sha256",
        /// ECDSA on brainpoolP384r1 with SHA-384, TLS 1.3 (RFC 8734).
        ECDSA_BRAINPOOLP384R1TLS13_SHA384 = 0x081B => "ecdsa_brainpoolP384r1tls13_sha384",
        /// ECDSA on brainpoolP512r1 with SHA-512, TLS 1.3 (RFC 8734).
        ECDSA_BRAINPOOLP512R1TLS13_SHA512 = 0x081C => "ecdsa_brainpoolP512r1tls13_sha512",
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::ToString;

    #[test]
    fn names_and_unknown_values() {
        assert_eq!(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.to_string(),
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(CipherSuite(0xABCD).to_string(), "0xabcd");
        assert_eq!(NamedGroup::BRAINPOOLP256R1.0, 26);
        assert_eq!(NamedGroup::X25519.0, 29);
        assert!(CipherSuite::TLS_AES_128_GCM_SHA256.is_tls13());
        assert!(!CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.is_tls13());
        assert!(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256.is_cbc());
        assert!(!CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.is_cbc());
    }
}
