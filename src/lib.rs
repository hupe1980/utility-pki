#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::exit
)]
#![warn(clippy::pedantic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::panic, clippy::expect_used, clippy::indexing_slicing))]
#![allow(clippy::module_name_repetitions, clippy::must_use_candidate, clippy::doc_markdown)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]

#[cfg(feature = "std")]
extern crate std;

pub mod cert;
pub mod check;
pub mod ids;
pub mod openssl;
pub mod profile;
pub mod profiles;
#[cfg(feature = "x509")]
#[cfg_attr(docsrs, doc(cfg(feature = "x509")))]
pub mod x509;

pub use cert::{CertRules, CertSignature, ExtendedKeyUsage, Extension, KeyUsage, SanRules, SubjectRules};
pub use check::{Finding, Item, Offer, Report, Session, Violation};
pub use ids::{CipherSuite, NamedGroup, SignatureScheme, TlsVersion};
pub use openssl::{OpensslConfig, Unsupported};
pub use profile::{Allowed, Curve, KeyRule, Level, Profile, PublicKey, Revocation, VersionRules};
