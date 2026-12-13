//! Verifier side of the CIE's NIS (see [`crate::nis`]).
//!
//! * Authenticity: EF.SOD of the IAS application signs the SHA-256 of `EF.ID_Servizi` (`A1`)
//!   and of the key in `EF.Servizi_Int.Kpub` (`A5`), through the same CSCA as the ICAO one.
//! * Originality: the chip signed the verifier's challenge with the private half of that key.
//!
//! Stricter than `cie-nis-java-sdk`, which logs a bad hash or a bad EF.SOD signature and goes
//! on, and than `cie-nis-cpp-sdk`, which does not check the chain to the CSCA.

use num_bigint::BigUint;

use super::VerifyError;
use super::passive::{PassiveAuthentication, TrustStore, verify_security_object};
use super::signature::{PublicKey, pkcs1_type1};
use crate::nis::{
    self, CHALLENGE_LENGTHS, NIS_LENGTH, NisRead, SOD_NUMBER_ID_SERVIZI, SOD_NUMBER_PUBLIC_KEY,
    public_key_der,
};
use crate::tlv;

const SEQUENCE: u32 = 0x30;
const INTEGER: u32 = 0x02;

/// What a verifier learns from a [`NisRead`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NisVerification {
    /// The 12 digits of `EF.ID_Servizi` and `H(KPUB)`: what enrollment stores. Taken from the
    /// read as is; they mean something only if [`NisVerification::is_authentic`].
    pub nis: String,
    pub public_key_hash: [u8; 32],
    /// EF.SOD signs both, through a Document Signer that chains to a trusted CSCA.
    pub passive_authentication: Result<PassiveAuthentication, VerifyError>,
    /// The card signed the verifier's challenge with the private half of that key.
    pub internal_authentication: Result<(), VerifyError>,
}

impl NisVerification {
    /// Both checks passed: the NIS is the issuer's, and the card that answered holds its key.
    pub fn is_authentic(&self) -> bool {
        self.passive_authentication.is_ok() && self.internal_authentication.is_ok()
    }
}

/// Verifies a read against the challenge the verifier issued for it, never one the reader
/// reports. Fails outright only when the files hold no NIS or no key to check.
pub fn verify_nis(
    read: &NisRead,
    challenge: &[u8],
    trust: &TrustStore,
) -> Result<NisVerification, VerifyError> {
    let nis = nis::nis(&read.id_servizi)?;
    let public_key_hash = nis::public_key_hash(&read.public_key)?;
    let internal_authentication = if CHALLENGE_LENGTHS.contains(&challenge.len()) {
        verify_nis_internal_authentication(
            &read.public_key,
            challenge,
            &read.internal_authentication,
        )
    } else {
        Err(VerifyError::Malformed(
            "Internal Authentication challenge outside 8 to 64 bytes",
        ))
    };
    Ok(NisVerification {
        nis,
        public_key_hash,
        passive_authentication: verify_nis_passive_authentication(
            &read.sod,
            &read.id_servizi,
            &read.public_key,
            trust,
        ),
        internal_authentication,
    })
}

/// Verifies the IAS EF.SOD (with its outer wrapper) over `EF.ID_Servizi` and
/// `EF.Servizi_Int.Kpub`, both as read.
pub fn verify_nis_passive_authentication(
    sod: &[u8],
    id_servizi: &[u8],
    public_key: &[u8],
    trust: &TrustStore,
) -> Result<PassiveAuthentication, VerifyError> {
    // The file may carry filler after its one object; the object wraps the ContentInfo.
    let (wrapper, _) = tlv::first_object(sod)?;
    let nis = id_servizi
        .get(..NIS_LENGTH)
        .ok_or(VerifyError::Malformed("EF.ID_Servizi shorter than a NIS"))?;
    verify_security_object(
        wrapper.value,
        &[
            (SOD_NUMBER_ID_SERVIZI, nis),
            (SOD_NUMBER_PUBLIC_KEY, public_key_der(public_key)?),
        ],
        trust,
        // Only the two files above are checked; whatever else the object lists is not read.
        |_| true,
    )
}

/// Verifies the Internal Authentication `signature` over `challenge` with the key in
/// `EF.Servizi_Int.Kpub`: RSA PKCS#1 v1.5 type 1 padding around the bare challenge.
///
/// This proves possession of that key only. The key must also have passed
/// [`verify_nis_passive_authentication`], or at access time match the `H(KPUB)` stored at
/// enrollment; otherwise a cloned card simply ships its own key pair.
pub fn verify_nis_internal_authentication(
    public_key: &[u8],
    challenge: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let key = tlv::expect_object(public_key_der(public_key)?, SEQUENCE)?.children()?;
    let [modulus, exponent] = key.as_slice() else {
        return Err(VerifyError::Malformed("RSAPublicKey shape"));
    };
    if modulus.tag != INTEGER || exponent.tag != INTEGER {
        return Err(VerifyError::Malformed("RSAPublicKey shape"));
    }
    let modulus = BigUint::from_bytes_be(modulus.value);
    let exponent = BigUint::from_bytes_be(exponent.value);
    let block = PublicKey::rsa_public(&modulus, &exponent, signature)?;

    // 00 01 FF…FF 00 ‖ challenge, with at least eight bytes of FF (RFC 8017 §9.2).
    if pkcs1_type1(block.len(), challenge).as_deref() == Some(block.as_slice()) {
        Ok(())
    } else {
        Err(VerifyError::InternalAuthentication)
    }
}
