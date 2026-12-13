//! The password a chip is opened with: the MRZ-derived key, or the Card Access Number.

use cie_mrz::{MrzData, compute_check_digit};
use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Cipher, KDF_PACE, kdf};
use crate::error::EmrtdError;

/// Wiped on drop: whoever holds it can open the chip.
#[derive(Clone, PartialEq, Eq)]
pub enum AccessKey {
    /// `MRZ_information`: document number, birth date and expiry date, each with its check digit.
    Mrz(String),
    /// The 6-digit Card Access Number printed on the document (PACE only).
    Can(String),
}

impl std::fmt::Debug for AccessKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mrz(_) => "Mrz([redacted])",
            Self::Can(_) => "Can([redacted])",
        })
    }
}

impl AccessKey {
    /// Builds the MRZ key from a check-digit-valid zone.
    pub fn from_mrz(mrz: &MrzData) -> Result<Self, EmrtdError> {
        let numeric = |s: &str| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit());
        if mrz.document_number.is_empty()
            || !numeric(&mrz.date_of_birth)
            || !numeric(&mrz.expiry_date)
        {
            return Err(EmrtdError::InvalidAccessKey);
        }
        let number = Zeroizing::new(format!("{:<<9}", mrz.document_number));
        // Sized up front: a reallocation would leave a copy behind.
        let mut information = String::with_capacity(number.len() + 15);
        for field in [number.as_str(), &mrz.date_of_birth, &mrz.expiry_date] {
            information.push_str(field);
            information.push_str(&compute_check_digit(field).to_string());
        }
        Ok(Self::Mrz(information))
    }

    /// `K = SHA-1(MRZ_information)`; the first 16 bytes are the BAC key seed.
    pub fn bac_key_seed(&self) -> Result<Zeroizing<[u8; 16]>, EmrtdError> {
        let Self::Mrz(information) = self else {
            return Err(EmrtdError::Unsupported("BAC needs the MRZ, not the CAN"));
        };
        let mut digest = Sha1::digest(information.as_bytes());
        let mut seed = Zeroizing::new([0u8; 16]);
        seed.copy_from_slice(&digest[..16]);
        digest.zeroize();
        Ok(seed)
    }

    /// `Kπ = KDF(f(π), 3)`, where `f` hashes the MRZ information and passes the CAN through.
    pub fn pace_key(&self, cipher: Cipher) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Mrz(information) => {
                let mut digest = Sha1::digest(information.as_bytes());
                let key = kdf(cipher, &digest, KDF_PACE);
                digest.zeroize();
                key
            }
            Self::Can(can) => kdf(cipher, can.as_bytes(), KDF_PACE),
        }
    }

    /// Password reference for `MSE:Set AT` tag `83`.
    pub(crate) fn pace_reference(&self) -> u8 {
        match self {
            Self::Mrz(_) => 0x01,
            Self::Can(_) => 0x02,
        }
    }
}

impl Drop for AccessKey {
    fn drop(&mut self) {
        match self {
            Self::Mrz(secret) | Self::Can(secret) => secret.zeroize(),
        }
    }
}
