//! A security profile: what a standard allows for TLS and certificates, as data.

use crate::check::{Report, Session, Violation};
use crate::ids::{CipherSuite, NamedGroup, SignatureScheme, TlsVersion};

/// How far a profile's contents have been checked against their source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Transcribed from another implementation or a secondary source; not yet checked
    /// clause by clause against the primary text. The string says from where.
    Transcribed(&'static str),
    /// Checked against the primary text named in [`Profile::source`].
    Verified,
}

/// How the peer is trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// A certificate chain to a configured CA (PKI).
    CaChain,
    /// A pinned key identity (e.g. the SKI of a self-signed certificate, as in EEBUS SHIP).
    Pinned,
    /// The profile does not say.
    Unspecified,
}

/// What the profile says about certificate revocation checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    /// Revocation must be checked (CRL or OCSP).
    Required,
    /// Revocation checking is recommended but not required.
    Recommended,
    /// The profile does not say, or does not use revocation (pinned keys).
    Unspecified,
}

/// A rule for the peer's certificate key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRule {
    /// RSA with at least this many bits.
    Rsa {
        /// Minimum modulus length.
        min_bits: u16,
    },
    /// ECDSA on this curve.
    Ec(NamedGroup),
    /// Ed25519.
    Ed25519,
}

/// The kind and size of a peer's public key, as the caller read it from the certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA with this modulus length.
    Rsa {
        /// Modulus length in bits.
        bits: u16,
    },
    /// ECDSA on this curve.
    Ec(NamedGroup),
    /// Ed25519.
    Ed25519,
}

impl core::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rsa { bits } => write!(f, "RSA-{bits}"),
            Self::Ec(curve) => write!(f, "ECDSA {curve}"),
            Self::Ed25519 => f.write_str("Ed25519"),
        }
    }
}

impl KeyRule {
    /// Whether `key` satisfies this rule.
    pub const fn accepts(self, key: PublicKey) -> bool {
        match (self, key) {
            (Self::Rsa { min_bits }, PublicKey::Rsa { bits }) => bits >= min_bits,
            (Self::Ec(want), PublicKey::Ec(have)) => want.0 == have.0,
            (Self::Ed25519, PublicKey::Ed25519) => true,
            _ => false,
        }
    }
}

/// A TLS and certificate profile.
///
/// Empty lists mean "not restricted by this profile", never "nothing allowed". A
/// profile is the rule a standard sets; the deployment may be stricter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Short stable identifier, e.g. `"ocpp-sp3"`.
    pub id: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// The primary text, with clause.
    pub source: &'static str,
    /// How far the contents are checked against [`Profile::source`].
    pub status: Status,
    /// Allowed protocol versions.
    pub versions: &'static [TlsVersion],
    /// Allowed cipher suites, in preference order (TLS 1.2 and 1.3 together).
    pub cipher_suites: &'static [CipherSuite],
    /// Allowed key-exchange groups, in preference order.
    pub groups: &'static [NamedGroup],
    /// Allowed signature schemes. Empty: not restricted.
    pub signature_schemes: &'static [SignatureScheme],
    /// Allowed peer certificate keys. Empty: not restricted.
    pub peer_keys: &'static [KeyRule],
    /// Both sides must present a certificate.
    pub mutual_auth: bool,
    /// How the peer is trusted.
    pub trust: Trust,
    /// Revocation checking.
    pub revocation: Revocation,
    /// Maximum certificate validity in days, when the profile limits it.
    pub max_cert_validity_days: Option<u32>,
    /// Things the profile requires that a session check cannot see (e.g. renegotiation
    /// intervals, key-usage extensions). Shown to people, not enforced.
    pub notes: &'static [&'static str],
}

impl Profile {
    /// The cipher suites of this profile for one protocol version, in preference order.
    pub fn suites_for(&self, version: TlsVersion) -> impl Iterator<Item = CipherSuite> + '_ {
        let tls13 = version == TlsVersion::TLS13;
        self.cipher_suites.iter().copied().filter(move |s| s.is_tls13() == tls13)
    }

    /// Check a negotiated session against this profile.
    pub fn check(&self, s: &Session) -> Report {
        let mut r = Report::new();
        if !self.versions.contains(&s.version) {
            r.push(Violation::Version(s.version));
        }
        // Empty means "not restricted by this profile" (see the type's docs).
        if !self.cipher_suites.is_empty() && !self.cipher_suites.contains(&s.cipher_suite) {
            r.push(Violation::CipherSuite(s.cipher_suite));
        } else if s.cipher_suite.is_tls13() != (s.version == TlsVersion::TLS13) {
            r.push(Violation::SuiteVersionMismatch(s.cipher_suite, s.version));
        }
        match s.group {
            Some(g) if !self.groups.is_empty() && !self.groups.contains(&g) => r.push(Violation::Group(g)),
            None if !self.groups.is_empty() => r.push(Violation::GroupUnknown),
            _ => {}
        }
        if let Some(sig) = s.signature_scheme {
            if !self.signature_schemes.is_empty() && !self.signature_schemes.contains(&sig) {
                r.push(Violation::SignatureScheme(sig));
            }
        }
        if self.mutual_auth && !s.mutual_auth {
            r.push(Violation::MutualAuthMissing);
        }
        match s.peer_key {
            Some(k) if !self.peer_keys.is_empty() && !self.peer_keys.iter().any(|rule| rule.accepts(k)) => {
                r.push(Violation::PeerKey(k));
            }
            None if !self.peer_keys.is_empty() => r.push(Violation::PeerKeyUnknown),
            _ => {}
        }
        if let (Some(max), Some(days)) = (self.max_cert_validity_days, s.peer_cert_validity_days) {
            if days > max {
                r.push(Violation::CertValidity { days, max });
            }
        }
        r
    }

    /// Cipher suites allowed by both `self` and `other`, in `self`'s preference order,
    /// written into `out`. Returns how many were written. For a device that has to
    /// satisfy two profiles at once.
    pub fn common_suites(&self, other: &Self, out: &mut [CipherSuite]) -> usize {
        let common = self.cipher_suites.iter().filter(|s| other.cipher_suites.contains(s));
        let mut n = 0;
        for (slot, s) in out.iter_mut().zip(common) {
            *slot = *s;
            n += 1;
        }
        n
    }
}
