//! The key agreement PACE and Chip Authentication run on: ECDH on a curve or DH in a group, behind
//! one byte-level interface so the protocols are written once.

use zeroize::Zeroizing;

use crate::dh::DhGroup;
use crate::ec::Curve;
use crate::error::EmrtdError;
use crate::transport::Entropy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAgreement {
    Ecdh(Curve),
    Dh(DhGroup),
}

impl KeyAgreement {
    /// A fresh private key: a scalar, or an exponent.
    pub fn random_private<E: Entropy + ?Sized>(
        &self,
        entropy: &mut E,
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        match self {
            Self::Ecdh(curve) => curve.random_scalar(entropy),
            Self::Dh(group) => group.random_exponent(entropy),
        }
    }

    /// The public key of `private` on the standard generator.
    pub fn public(&self, private: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        match self {
            Self::Ecdh(curve) => curve.base_mul(private),
            Self::Dh(group) => group.power(&group.generator(), private),
        }
    }

    /// The public key of `private` on another generator (PACE's mapped one).
    pub fn public_on(&self, generator: &[u8], private: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        match self {
            Self::Ecdh(curve) => curve.mul(generator, private),
            Self::Dh(group) => group.power(generator, private),
        }
    }

    /// The shared secret the KDF takes: the x coordinate of the shared point, or the shared
    /// value as long as `p`. Rejects a peer key off the curve or outside the subgroup.
    pub fn shared_secret(
        &self,
        peer: &[u8],
        private: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        match self {
            Self::Ecdh(curve) => {
                let shared = Zeroizing::new(curve.mul(peer, private)?);
                Ok(Zeroizing::new(curve.x_coordinate(&shared)?.to_vec()))
            }
            Self::Dh(group) => group.agree(peer, private),
        }
    }

    /// The PACE generic mapping: the generator `nonce` maps to, given the peer's mapping key and
    /// our own (§4.4.3.3.1).
    pub fn map_generic(
        &self,
        nonce: &[u8],
        peer_map_public: &[u8],
        map_private: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        match self {
            Self::Ecdh(curve) => {
                let shared = Zeroizing::new(curve.mul(peer_map_public, map_private)?);
                Ok(Zeroizing::new(curve.map_generic(nonce, &shared)?))
            }
            Self::Dh(group) => {
                let shared = group.agree(peer_map_public, map_private)?;
                Ok(Zeroizing::new(group.map_generic(nonce, &shared)?))
            }
        }
    }

    /// The tag of the public key inside a public key data object (`7F49`): `86` for a point,
    /// `84` for a DH value (TR-03110 part 3, D.3).
    pub fn public_key_tag(&self) -> u8 {
        match self {
            Self::Ecdh(_) => 0x86,
            Self::Dh(_) => 0x84,
        }
    }

    /// A public key as it goes to the chip, in a `GENERAL AUTHENTICATE` data object or a public
    /// key data object: an uncompressed point as is, a DH value as an unsigned integer in the
    /// fewest octets (TR-03110 part 3, D.2.1.1 and D.3.2) — what chips and JMRTD send. Values
    /// stay fixed-width inside this crate; the shared secret always does.
    pub fn encode_public(&self, public: &[u8]) -> Vec<u8> {
        match self {
            Self::Ecdh(_) => public.to_vec(),
            Self::Dh(_) => {
                let skip = public.iter().take_while(|byte| **byte == 0).count();
                public[skip.min(public.len().saturating_sub(1))..].to_vec()
            }
        }
    }

    /// Byte length of an encoded public key.
    pub fn public_len(&self) -> usize {
        match self {
            Self::Ecdh(curve) => 1 + 2 * curve.field_len(),
            Self::Dh(group) => group.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dh_public_value_goes_out_in_its_fewest_octets() {
        let dh = KeyAgreement::Dh(DhGroup::from_parameter_id(2).unwrap());
        assert_eq!(dh.encode_public(&[0, 0, 0x12, 0x34]), [0x12, 0x34]);
        assert_eq!(dh.encode_public(&[0x92, 0x34]), [0x92, 0x34]);
        assert_eq!(dh.encode_public(&[0, 0]), [0]);
        // A point keeps its fixed-width uncompressed form.
        let ecdh = KeyAgreement::Ecdh(Curve::P256);
        let point = Curve::P256.base_mul(&[1]).unwrap();
        assert_eq!(ecdh.encode_public(&point), point);
    }

    #[test]
    fn a_dh_value_shorter_than_p_agrees_like_its_padded_form() {
        let group = DhGroup::from_parameter_id(2).unwrap();
        let dh = KeyAgreement::Dh(group.clone());
        // Some public value with a leading zero octet.
        let public = (1u16..=u16::MAX)
            .map(|exponent| {
                group
                    .power(&group.generator(), &exponent.to_be_bytes())
                    .unwrap()
            })
            .find(|value| value[0] == 0)
            .expect("about one value in 256 starts with a zero octet");
        let short = dh.encode_public(&public);
        assert!(short.len() < public.len());
        assert_eq!(
            dh.shared_secret(&short, &[7]).unwrap(),
            dh.shared_secret(&public, &[7]).unwrap()
        );
    }
}
