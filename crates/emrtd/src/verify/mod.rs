//! The verifier's half: Passive Authentication over EF.SOD and the Active Authentication
//! signature check ([`verify_document`] for a whole read), and the same for the CIE's IAS
//! application: the NIS ([`verify_nis`]).
//! Behind the `verify` feature — the backend runs this over the raw bytes a device uploads;
//! nothing here talks to a chip.
//!
//! Signatures come in every padding issuers and cards use: RSA PKCS#1 v1.5 (digest parameters
//! `NULL` or absent, or around the bare data as cards sign it), RSASSA-PSS, ISO/IEC 9796-2 with
//! either trailer, and ECDSA.
//!
//! X.509 and CMS are read with the crate's own tolerant TLV reader rather than a strict DER
//! decoder: country signing certificates in the field carry encodings a strict decoder rejects,
//! and a verifier only needs the signed byte ranges, the keys and the names.

mod active;
mod document;
mod nis;
mod passive;
mod signature;
mod x509;

use sha1::Sha1;
use sha2::{Digest as _, Sha224, Sha256, Sha384, Sha512};
use thiserror::Error;

pub use active::{check_recovered_message, verify_active_authentication};
pub use document::{Check, DocumentVerification, verify_document};
pub use nis::{
    NisVerification, verify_nis, verify_nis_internal_authentication,
    verify_nis_passive_authentication,
};
pub use passive::{PassiveAuthentication, TrustStore, verify_passive_authentication};
pub use x509::{Certificate, name_attribute};

use crate::error::EmrtdError;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("malformed structure: {0}")]
    Malformed(&'static str),
    #[error("unsupported algorithm: {0}")]
    Unsupported(&'static str),
    #[error("EF.SOD does not carry an LDS security object")]
    ContentType,
    #[error("EF.SOD carries no certificate for its signer")]
    NoSignerCertificate,
    #[error("signed attributes do not match the security object")]
    SignedAttributes,
    #[error("signature does not verify")]
    Signature,
    #[error("the document signer does not chain to a trusted country signing certificate")]
    UntrustedSigner,
    #[error("data group {0} is not covered by EF.SOD")]
    DataGroupNotInSod(u8),
    #[error("data group {0} does not match its hash in EF.SOD")]
    DataGroupHashMismatch(u8),
    #[error("Active Authentication response does not match the challenge")]
    ActiveAuthentication,
    #[error("NIS Internal Authentication response does not match the challenge")]
    InternalAuthentication,
}

impl From<EmrtdError> for VerifyError {
    fn from(error: EmrtdError) -> Self {
        match error {
            EmrtdError::Unsupported(what) => Self::Unsupported(what),
            EmrtdError::Malformed(what) => Self::Malformed(what),
            _ => Self::Malformed("invalid elliptic curve key"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    /// From the DER content bytes of a digest algorithm identifier.
    pub fn from_oid(oid: &[u8]) -> Result<Self, VerifyError> {
        match oid {
            [0x2B, 0x0E, 0x03, 0x02, 0x1A] => Ok(Self::Sha1),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last] => match last {
                1 => Ok(Self::Sha256),
                2 => Ok(Self::Sha384),
                3 => Ok(Self::Sha512),
                4 => Ok(Self::Sha224),
                _ => Err(VerifyError::Unsupported("digest algorithm")),
            },
            _ => Err(VerifyError::Unsupported("digest algorithm")),
        }
    }

    pub(crate) fn oid(self) -> &'static [u8] {
        match self {
            Self::Sha1 => &[0x2B, 0x0E, 0x03, 0x02, 0x1A],
            Self::Sha224 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
            Self::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Self::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Self::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($hasher:ty) => {{
                let mut hasher = <$hasher>::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }};
        }
        match self {
            Self::Sha1 => run!(Sha1),
            Self::Sha224 => run!(Sha224),
            Self::Sha256 => run!(Sha256),
            Self::Sha384 => run!(Sha384),
            Self::Sha512 => run!(Sha512),
        }
    }
}
