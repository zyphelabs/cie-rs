//! Public keys and signature verification: RSA PKCS#1 v1.5, RSASSA-PSS and ECDSA.
//!
//! RSA is implemented on a plain modular exponentiation. Everything here is a public-key
//! operation over public data, so constant time is not a concern, and ISO/IEC 9796-2 (Active
//! Authentication) needs the raw operation anyway.

use num_bigint::BigUint;

use super::{Digest, VerifyError};
use crate::ec::Curve;
use crate::security_info::ec_public_key;
use crate::tlv::{self, Object};

const SEQUENCE: u32 = 0x30;
const INTEGER: u32 = 0x02;
const OID: u32 = 0x06;
const BIT_STRING: u32 = 0x03;

const RSA_ENCRYPTION: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const RSASSA_PSS: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const MGF1: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
const EC_PUBLIC_KEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const PKCS1: [u8; 8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
const ECDSA_WITH_SHA1: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
const ECDSA_WITH_SHA2: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Rsa { modulus: BigUint, exponent: BigUint },
    Ec { curve: Curve, point: Vec<u8> },
}

impl PublicKey {
    /// From a `SubjectPublicKeyInfo` object.
    pub fn from_spki(spki: &Object<'_>) -> Result<Self, VerifyError> {
        let algorithm = spki.child(SEQUENCE)?.child(OID)?.value;
        if algorithm == EC_PUBLIC_KEY {
            let (curve, point) = ec_public_key(spki)?;
            return Ok(Self::Ec { curve, point });
        }
        if algorithm != RSA_ENCRYPTION && algorithm != RSASSA_PSS {
            return Err(VerifyError::Unsupported("public key algorithm"));
        }
        let [0x00, key @ ..] = spki.child(BIT_STRING)?.value else {
            return Err(VerifyError::Malformed("RSA public key bit string"));
        };
        let fields = tlv::expect_object(key, SEQUENCE)?.children()?;
        let [modulus, exponent] = fields.as_slice() else {
            return Err(VerifyError::Malformed("RSAPublicKey shape"));
        };
        if modulus.tag != INTEGER || exponent.tag != INTEGER {
            return Err(VerifyError::Malformed("RSAPublicKey shape"));
        }
        Ok(Self::Rsa {
            modulus: BigUint::from_bytes_be(modulus.value),
            exponent: BigUint::from_bytes_be(exponent.value),
        })
    }

    /// Byte length of the RSA modulus.
    pub(crate) fn modulus_len(modulus: &BigUint) -> usize {
        (modulus.bits() as usize).div_ceil(8)
    }

    /// The raw RSA public operation, left-padded to the modulus length.
    pub(crate) fn rsa_public(
        modulus: &BigUint,
        exponent: &BigUint,
        signature: &[u8],
    ) -> Result<Vec<u8>, VerifyError> {
        let value = BigUint::from_bytes_be(signature);
        if value >= *modulus || modulus.bits() < 1024 {
            return Err(VerifyError::Signature);
        }
        let bytes = value.modpow(exponent, modulus).to_bytes_be();
        let mut out = vec![0u8; Self::modulus_len(modulus).saturating_sub(bytes.len())];
        out.extend(bytes);
        Ok(out)
    }

    /// Verifies `signature` over `message` under an X.509/CMS `AlgorithmIdentifier`.
    /// `fallback` is the digest to use when the identifier names the key type alone, as CMS
    /// signer infos do with plain `rsaEncryption`.
    pub fn verify(
        &self,
        algorithm: &Object<'_>,
        fallback: Option<Digest>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        let fields = algorithm.children()?;
        let oid = fields
            .first()
            .filter(|field| field.tag == OID)
            .ok_or(VerifyError::Malformed(
                "AlgorithmIdentifier without an identifier",
            ))?
            .value;
        let fallback = fallback.ok_or(VerifyError::Unsupported("signature algorithm"));

        match self {
            Self::Rsa { modulus, exponent } => {
                let encoded = Self::rsa_public(modulus, exponent, signature)?;
                if oid == RSASSA_PSS {
                    let parameters = fields
                        .get(1)
                        .ok_or(VerifyError::Malformed("PSS parameters"))?;
                    return pss_verify(&encoded, modulus.bits() as usize, parameters, message);
                }
                let digest = match oid.strip_prefix(&PKCS1) {
                    Some([0x01]) => fallback?,
                    Some([0x05]) => Digest::Sha1,
                    Some([0x0B]) => Digest::Sha256,
                    Some([0x0C]) => Digest::Sha384,
                    Some([0x0D]) => Digest::Sha512,
                    Some([0x0E]) => Digest::Sha224,
                    _ => return Err(VerifyError::Unsupported("RSA signature algorithm")),
                };
                pkcs1_verify(&encoded, digest, message)
            }
            Self::Ec { curve, point } => {
                let digest = if oid == ECDSA_WITH_SHA1 {
                    Digest::Sha1
                } else {
                    match oid.strip_prefix(&ECDSA_WITH_SHA2) {
                        Some([0x01]) => Digest::Sha224,
                        Some([0x02]) => Digest::Sha256,
                        Some([0x03]) => Digest::Sha384,
                        Some([0x04]) => Digest::Sha512,
                        _ if oid == EC_PUBLIC_KEY => fallback?,
                        _ => return Err(VerifyError::Unsupported("ECDSA signature algorithm")),
                    }
                };
                // X9.62: SEQUENCE { r INTEGER, s INTEGER }
                let integers = tlv::expect_object(signature, SEQUENCE)?.children()?;
                let [r, s] = integers.as_slice() else {
                    return Err(VerifyError::Malformed("ECDSA signature shape"));
                };
                if r.tag != INTEGER || s.tag != INTEGER {
                    return Err(VerifyError::Malformed("ECDSA signature shape"));
                }
                curve
                    .ecdsa_verify(point, &digest.hash(&[message]), r.value, s.value)
                    .then_some(())
                    .ok_or(VerifyError::Signature)
            }
        }
    }
}

/// EMSA-PKCS1-v1_5: the encoding is deterministic, so rebuild it and compare. Signers disagree on
/// whether the digest parameters are `NULL` or absent; both are accepted.
pub(crate) fn pkcs1_verify(
    encoded: &[u8],
    digest: Digest,
    message: &[u8],
) -> Result<(), VerifyError> {
    let hash = digest.hash(&[message]);
    [true, false]
        .into_iter()
        .any(|with_null| {
            let mut algorithm = tlv::encode(0x06, digest.oid());
            if with_null {
                algorithm.extend([0x05, 0x00]);
            }
            let mut info = tlv::encode(0x30, &algorithm);
            info.extend(tlv::encode(0x04, &hash));
            pkcs1_type1(encoded.len(), &tlv::encode(0x30, &info)).as_deref() == Some(encoded)
        })
        .then_some(())
        .ok_or(VerifyError::Signature)
}

/// `00 01 FF…FF 00 ‖ data` at `len` bytes, with the eight bytes of `FF` RFC 8017 §9.2 asks for
/// at least: RSA PKCS#1 v1.5 type 1 padding around whatever the signer was handed, a
/// `DigestInfo` or, as smart cards also do, the data itself.
pub(crate) fn pkcs1_type1(len: usize, data: &[u8]) -> Option<Vec<u8>> {
    let padding = len.checked_sub(data.len() + 3).filter(|len| *len >= 8)?;
    let mut block = vec![0x00, 0x01];
    block.extend(std::iter::repeat_n(0xFF, padding));
    block.push(0x00);
    block.extend_from_slice(data);
    Some(block)
}

/// EMSA-PSS verification (RFC 8017 §9.1.2) with MGF1.
fn pss_verify(
    encoded: &[u8],
    modulus_bits: usize,
    parameters: &Object<'_>,
    message: &[u8],
) -> Result<(), VerifyError> {
    // RSASSA-PSS-params: [0] hash (default SHA-1), [1] MGF1 with its own hash, [2] salt length
    // (default 20), [3] trailer field (must be 1).
    let (mut digest, mut mask_digest, mut salt_len) = (Digest::Sha1, Digest::Sha1, 20usize);
    for parameter in parameters.children()? {
        let inner = parameter.children()?;
        let inner = inner
            .first()
            .ok_or(VerifyError::Malformed("PSS parameter"))?;
        match (parameter.tag, inner.tag) {
            (0xA0, SEQUENCE) => digest = Digest::from_oid(inner.child(OID)?.value)?,
            (0xA1, SEQUENCE) if inner.child(OID)?.value == MGF1 => {
                mask_digest = Digest::from_oid(inner.child(SEQUENCE)?.child(OID)?.value)?;
            }
            (0xA2, INTEGER) if inner.value.len() <= 2 => {
                salt_len = inner
                    .value
                    .iter()
                    .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
            }
            (0xA3, INTEGER) if inner.value == [1] => {}
            _ => return Err(VerifyError::Unsupported("PSS parameters")),
        }
    }

    let em_bits = modulus_bits - 1;
    let em_len = em_bits.div_ceil(8);
    // The encoded message may be one byte shorter than the modulus.
    let encoded = encoded
        .get(encoded.len().saturating_sub(em_len)..)
        .ok_or(VerifyError::Signature)?;
    let hash_len = digest.output_len();
    if encoded.len() < hash_len + salt_len + 2 || encoded.last() != Some(&0xBC) {
        return Err(VerifyError::Signature);
    }
    let (masked_db, rest) = encoded.split_at(encoded.len() - hash_len - 1);
    let hash = &rest[..hash_len];
    let top_mask = 0xFFu8 >> (8 * em_len - em_bits);
    if masked_db[0] & !top_mask != 0 {
        return Err(VerifyError::Signature);
    }

    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(mgf1(mask_digest, hash, masked_db.len()))
        .map(|(byte, mask)| byte ^ mask)
        .collect();
    db[0] &= top_mask;
    let (padding, salt) = db.split_at(db.len() - salt_len);
    let Some((&0x01, zeros)) = padding.split_last() else {
        return Err(VerifyError::Signature);
    };
    if zeros.iter().any(|byte| *byte != 0) {
        return Err(VerifyError::Signature);
    }

    let message_hash = digest.hash(&[message]);
    (digest.hash(&[&[0u8; 8], &message_hash, salt]) == hash)
        .then_some(())
        .ok_or(VerifyError::Signature)
}

fn mgf1(digest: Digest, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + digest.output_len());
    let mut counter = 0u32;
    while out.len() < len {
        out.extend(digest.hash(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}
