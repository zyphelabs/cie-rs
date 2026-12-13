//! Verifier side of a whole [`DocumentRead`]: what CAN + NFC or MRZ + NFC brought back.
//!
//! Passive Authentication decides whether the files are the issuer's. Chip and Active
//! Authentication decide whether the chip is the one they were issued to, and count only when
//! the data group they rest on (DG14, DG15) passed Passive Authentication.

use super::VerifyError;
use super::active::verify_active_authentication;
use super::passive::{PassiveAuthentication, TrustStore, verify_passive_authentication};
use crate::document::{CHALLENGE_LENGTH, DocumentRead};
use crate::security_info::SecurityInfos;

/// The outcome of a check that a document may not offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Passed,
    Failed(String),
    /// The document or the read gave this check nothing to work on.
    NotPerformed(&'static str),
}

impl Check {
    fn failed(reason: impl ToString) -> Self {
        Self::Failed(reason.to_string())
    }
}

/// What a verifier learns from a [`DocumentRead`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentVerification {
    /// EF.SOD signature, Document Signer → trusted CSCA, and the hash of every data group read.
    pub passive_authentication: Result<PassiveAuthentication, VerifyError>,
    /// The reader reports having run Chip Authentication with the key in DG14, and DG14 passed
    /// Passive Authentication. The exchange itself convinces only the device that ran it.
    pub chip_authentication: Check,
    /// The chip signed the verifier's challenge with the key in DG15, and DG15 passed Passive
    /// Authentication.
    pub active_authentication: Check,
}

impl DocumentVerification {
    /// The files are the issuer's, and no check the document offers failed.
    pub fn is_authentic(&self) -> bool {
        self.passive_authentication.is_ok()
            && !matches!(self.chip_authentication, Check::Failed(_))
            && !matches!(self.active_authentication, Check::Failed(_))
    }

    /// [`DocumentVerification::is_authentic`], and the chip signed the verifier's own challenge:
    /// the one proof of an original chip that does not rest on the reader's word.
    pub fn is_original(&self) -> bool {
        self.is_authentic() && self.active_authentication == Check::Passed
    }
}

/// Verifies a read against the trusted CSCAs and the Active Authentication challenge the
/// verifier issued for it, if it issued one.
pub fn verify_document(
    read: &DocumentRead,
    active_authentication_challenge: Option<&[u8]>,
    trust: &TrustStore,
) -> DocumentVerification {
    let data_groups: Vec<(u8, &[u8])> = read
        .data_groups
        .iter()
        .map(|(number, file)| (*number, file.as_slice()))
        .collect();
    let group = |number: u8| {
        data_groups
            .iter()
            .find(|(read, _)| *read == number)
            .map(|(_, file)| *file)
    };

    let passive_authentication = verify_passive_authentication(&read.sod, &data_groups, trust);
    let authenticated = |number: u8| {
        passive_authentication
            .as_ref()
            .is_ok_and(|outcome| outcome.verified_data_groups.contains(&number))
    };

    let chip_authentication = match (&read.chip_authentication, group(14)) {
        (None, dg14) => match dg14.and_then(|file| SecurityInfos::from_dg14(file).ok()) {
            Some(infos) if !infos.chip_authentication_keys.is_empty() => {
                Check::NotPerformed("the reader did not run it")
            }
            // A key on domain parameters this build cannot use is skipped when DG14 is parsed.
            Some(infos) if !infos.chip_authentication.is_empty() => {
                Check::NotPerformed("DG14 offers it on a key this build cannot use")
            }
            _ => Check::NotPerformed("the document does not support it"),
        },
        (Some(_), None) => Check::failed("DG14 was not read"),
        (Some(outcome), Some(dg14)) => {
            let declared = SecurityInfos::from_dg14(dg14).is_ok_and(|infos| {
                infos
                    .chip_authentication_keys
                    .iter()
                    .any(|key| key.public == outcome.chip_public_key)
            });
            if !declared {
                Check::failed("the key the chip authenticated with is not the one in DG14")
            } else if !authenticated(14) {
                Check::failed("DG14 did not pass Passive Authentication")
            } else {
                Check::Passed
            }
        }
    };

    let active_authentication = match (
        &read.active_authentication,
        group(15),
        active_authentication_challenge,
    ) {
        (None, None, _) => Check::NotPerformed("the document does not support it"),
        (None, Some(_), _) => Check::NotPerformed("no challenge was sent to the chip"),
        (Some(_), None, _) => Check::failed("DG15 was not read"),
        (Some(_), Some(_), None) => Check::failed("the challenge is missing"),
        (Some(signature), Some(dg15), Some(challenge)) => {
            let algorithm = group(14)
                .and_then(|dg14| SecurityInfos::from_dg14(dg14).ok())
                .and_then(|infos| infos.active_authentication_algorithm);
            match <[u8; CHALLENGE_LENGTH]>::try_from(challenge) {
                Err(_) => Check::failed("the challenge must be 8 bytes"),
                Ok(challenge) => {
                    match verify_active_authentication(
                        dg15,
                        algorithm.as_deref(),
                        &challenge,
                        signature,
                    ) {
                        Err(error) => Check::failed(error),
                        Ok(()) if !authenticated(15) => {
                            Check::failed("DG15 did not pass Passive Authentication")
                        }
                        Ok(()) => Check::Passed,
                    }
                }
            }
        }
    };

    DocumentVerification {
        passive_authentication,
        chip_authentication,
        active_authentication,
    }
}
