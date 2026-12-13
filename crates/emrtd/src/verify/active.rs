//! Active Authentication, verifier side (ICAO 9303 part 11 §6.1): the chip signed the verifier's
//! challenge with the private key behind DG15.
//!
//! This proves possession of the DG15 key only. DG15 itself must have passed Passive
//! Authentication, or a cloned chip simply ships its own key pair.

use super::signature::PublicKey;
use super::{Digest, VerifyError};
use crate::tlv;

const SEQUENCE: u32 = 0x30;
/// BSI `ecdsa-plain-signatures` (0.4.0.127.0.7.1.1.4.1); the final arc names the hash.
const ECDSA_PLAIN: [u8; 9] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x01, 0x04, 0x01];

/// Verifies `signature` over `challenge` with the key in `dg15` (the file, with its `6F` wrapper).
/// `ecdsa_algorithm` is `SecurityInfos::active_authentication_algorithm` from DG14, which ECDSA
/// documents must carry; without it the hash is taken from the key size.
pub fn verify_active_authentication(
    dg15: &[u8],
    ecdsa_algorithm: Option<&[u8]>,
    challenge: &[u8; 8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let spki = tlv::expect_object(dg15, 0x6F)?.child(SEQUENCE)?;
    match PublicKey::from_spki(&spki)? {
        PublicKey::Rsa { modulus, exponent } => {
            let recovered = PublicKey::rsa_public(&modulus, &exponent, signature)?;
            // ISO/IEC 9796-2 lets the signer emit min(F, n − F); a valid F ends in the nibble C.
            if recovered.last().is_some_and(|byte| byte & 0x0F == 0x0C) {
                return check_recovered_message(&recovered, challenge);
            }
            let alternative =
                (&modulus - num_bigint::BigUint::from_bytes_be(&recovered)).to_bytes_be();
            check_recovered_message(&alternative, challenge)
        }
        PublicKey::Ec { curve, point } => {
            let digest = match ecdsa_algorithm.map(|oid| oid.strip_prefix(&ECDSA_PLAIN)) {
                Some(Some([1])) => Digest::Sha1,
                Some(Some([2])) => Digest::Sha224,
                Some(Some([3])) => Digest::Sha256,
                Some(Some([4])) => Digest::Sha384,
                Some(Some([5])) => Digest::Sha512,
                Some(_) => return Err(VerifyError::Unsupported("Active Authentication algorithm")),
                None => match curve.field_len() {
                    ..=32 => Digest::Sha256,
                    33..=48 => Digest::Sha384,
                    _ => Digest::Sha512,
                },
            };
            // Plain format: r ‖ s, each as long as the group order.
            if signature.is_empty() || !signature.len().is_multiple_of(2) {
                return Err(VerifyError::ActiveAuthentication);
            }
            let (r, s) = signature.split_at(signature.len() / 2);
            curve
                .ecdsa_verify(&point, &digest.hash(&[challenge]), r, s)
                .then_some(())
                .ok_or(VerifyError::ActiveAuthentication)
        }
    }
}

/// Checks a recovered ISO/IEC 9796-2 scheme 1 message representative
/// `F = 6A ‖ M1 ‖ H(M1 ‖ M2) ‖ T` against `M2 = challenge`.
pub fn check_recovered_message(recovered: &[u8], challenge: &[u8; 8]) -> Result<(), VerifyError> {
    const FAILED: VerifyError = VerifyError::ActiveAuthentication;
    let (digest, trailer_len) = match recovered {
        [.., 0xBC] => (Digest::Sha1, 1),
        [.., 0x33, 0xCC] => (Digest::Sha1, 2),
        [.., 0x34, 0xCC] => (Digest::Sha256, 2),
        [.., 0x35, 0xCC] => (Digest::Sha512, 2),
        [.., 0x36, 0xCC] => (Digest::Sha384, 2),
        [.., 0x38, 0xCC] => (Digest::Sha224, 2),
        _ => return Err(FAILED),
    };
    // Header 6A: partial recovery — the challenge is not in the signature, the verifier knows it.
    let body = match recovered {
        [0x6A, body @ ..] => &body[..body.len().checked_sub(trailer_len).ok_or(FAILED)?],
        _ => return Err(FAILED),
    };
    let split = body.len().checked_sub(digest.output_len()).ok_or(FAILED)?;
    let (m1, hash) = body.split_at(split);
    (digest.hash(&[m1, challenge]) == hash)
        .then_some(())
        .ok_or(FAILED)
}
