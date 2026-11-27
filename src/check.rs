//! Checking a negotiated session against a profile.

use core::fmt;

use crate::ids::{CipherSuite, NamedGroup, SignatureScheme, TlsVersion};
use crate::profile::PublicKey;

/// What was negotiated, as the TLS library reports it after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The protocol version.
    pub version: TlsVersion,
    /// The cipher suite.
    pub cipher_suite: CipherSuite,
    /// The key-exchange group, when the library reports it.
    pub group: Option<NamedGroup>,
    /// The peer's signature scheme in the handshake, when the library reports it.
    pub signature_scheme: Option<SignatureScheme>,
    /// Whether both sides authenticated with a certificate.
    pub mutual_auth: bool,
    /// The peer certificate's public key, as read from the certificate.
    pub peer_key: Option<PublicKey>,
    /// The peer certificate's validity period (notAfter − notBefore) in days.
    pub peer_cert_validity_days: Option<u32>,
}

/// One way a session breaks a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// The protocol version is not allowed.
    Version(TlsVersion),
    /// The cipher suite is not allowed.
    CipherSuite(CipherSuite),
    /// A TLS 1.3 suite with TLS 1.2, or the other way round.
    SuiteVersionMismatch(CipherSuite, TlsVersion),
    /// The key-exchange group is not allowed.
    Group(NamedGroup),
    /// The profile restricts groups, but the session does not say which was used.
    GroupUnknown,
    /// The signature scheme is not allowed.
    SignatureScheme(SignatureScheme),
    /// The profile requires mutual authentication and the client presented no certificate.
    MutualAuthMissing,
    /// The peer's certificate key is not allowed.
    PeerKey(PublicKey),
    /// The profile restricts certificate keys, but the session does not say which was used.
    PeerKeyUnknown,
    /// The peer's certificate is valid for longer than the profile allows.
    CertValidity {
        /// The certificate's validity in days.
        days: u32,
        /// The profile's maximum.
        max: u32,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(v) => write!(f, "{v} is not allowed"),
            Self::CipherSuite(s) => write!(f, "cipher suite {s} is not allowed"),
            Self::SuiteVersionMismatch(s, v) => write!(f, "cipher suite {s} cannot be used with {v}"),
            Self::Group(g) => write!(f, "key-exchange group {g} is not allowed"),
            Self::GroupUnknown => f.write_str("the key-exchange group is restricted but was not reported"),
            Self::SignatureScheme(s) => write!(f, "signature scheme {s} is not allowed"),
            Self::MutualAuthMissing => f.write_str("mutual authentication is required"),
            Self::PeerKey(k) => write!(f, "peer certificate key {k} is not allowed"),
            Self::PeerKeyUnknown => f.write_str("the peer key is restricted but was not reported"),
            Self::CertValidity { days, max } => {
                write!(f, "certificate valid for {days} days, at most {max} allowed")
            }
        }
    }
}

/// The result of a check: every violation found, without allocating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    items: [Option<Violation>; Report::CAPACITY],
    len: usize,
}

impl Report {
    /// The most violations one check can report: one per rule.
    pub const CAPACITY: usize = 8;

    pub(crate) const fn new() -> Self {
        Self { items: [None; Self::CAPACITY], len: 0 }
    }

    pub(crate) fn push(&mut self, v: Violation) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(v);
            self.len += 1;
        }
    }

    /// Whether the session satisfies the profile.
    pub const fn is_ok(&self) -> bool {
        self.len == 0
    }

    /// The violations, in rule order.
    pub fn violations(&self) -> impl Iterator<Item = Violation> + '_ {
        self.items.iter().take(self.len).filter_map(|v| *v)
    }
}
