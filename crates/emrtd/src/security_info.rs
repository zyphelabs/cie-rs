//! `SecurityInfos` (ICAO 9303 part 11 §9.2): what EF.CardAccess and DG14 advertise about the
//! protocols a chip speaks.

use crate::agreement::KeyAgreement;
use crate::crypto::Cipher;
use crate::dh::DhGroup;
use crate::ec::Curve;
use crate::error::EmrtdError;
use crate::pace::{PaceProtocol, cipher_for_oid_arc};
use crate::tlv::{self, Object};

const SEQUENCE: u32 = 0x30;
const SET: u32 = 0x31;
const OID: u32 = 0x06;
const INTEGER: u32 = 0x02;
const BIT_STRING: u32 = 0x03;
const OCTET_STRING: u32 = 0x04;

/// `bsi-de protocols(2) smartcard(2)`: 0.4.0.127.0.7.2.2.
const BSI_SMARTCARD: [u8; 7] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02];
const ARC_PK: u8 = 1;
const ARC_CA: u8 = 3;
const ARC_PACE: u8 = 4;
/// `id-icao-mrtd-security-aaProtocolObject` (2.23.136.1.1.5).
const OID_ACTIVE_AUTHENTICATION: [u8; 6] = [0x67, 0x81, 0x08, 0x01, 0x01, 0x05];
/// `dhpublicnumber` (1.2.840.10046.2.1), the X9.42 DH key type.
const OID_DH_PUBLIC_NUMBER: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01];
/// `dhKeyAgreement` (1.2.840.113549.1.3.1), the PKCS #3 DH key type, which DG14 may use for a
/// Chip Authentication key: its parameters carry no subgroup order.
const OID_DH_KEY_AGREEMENT: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01];
/// `id-ecPublicKey` (1.2.840.10045.2.1).
const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceMapping {
    DhGeneric,
    EcdhGeneric,
    DhIntegrated,
    EcdhIntegrated,
    EcdhChipAuthentication,
}

impl PaceMapping {
    fn from_arc(arc: u8) -> Option<Self> {
        match arc {
            1 => Some(Self::DhGeneric),
            2 => Some(Self::EcdhGeneric),
            3 => Some(Self::DhIntegrated),
            4 => Some(Self::EcdhIntegrated),
            6 => Some(Self::EcdhChipAuthentication),
            _ => None,
        }
    }

    fn is_dh(self) -> bool {
        matches!(self, Self::DhGeneric | Self::DhIntegrated)
    }

    /// Whether this build runs it: the generic mapping, and Chip Authentication Mapping, whose
    /// exchange is the generic one.
    fn is_implemented(self) -> bool {
        matches!(
            self,
            Self::DhGeneric | Self::EcdhGeneric | Self::EcdhChipAuthentication
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaceInfo {
    /// The full protocol identifier, as sent back in `MSE:Set AT`.
    pub oid: Vec<u8>,
    pub mapping: PaceMapping,
    pub cipher: Cipher,
    /// A standardized set of domain parameters, or the id of a [`PaceDomainParameters`] the chip
    /// spells out; absent when the chip has a single set.
    pub parameter_id: Option<u8>,
}

/// `PACEDomainParameterInfo`: domain parameters a chip spells out instead of using a
/// standardized set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaceDomainParameters {
    pub mapping: PaceMapping,
    pub agreement: KeyAgreement,
    pub parameter_id: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipAuthenticationInfo {
    /// The full protocol identifier, as sent back in `MSE:Set AT`.
    pub oid: Vec<u8>,
    pub agreement: ChipAuthenticationAgreement,
    pub cipher: Cipher,
    pub version: u8,
    pub key_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipAuthenticationAgreement {
    Dh,
    Ecdh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipAuthenticationPublicKey {
    pub agreement: KeyAgreement,
    /// Uncompressed SEC1 point, or the DH public value as long as `p`.
    pub public: Vec<u8>,
    pub key_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityInfos {
    pub pace: Vec<PaceInfo>,
    pub pace_domain_parameters: Vec<PaceDomainParameters>,
    pub chip_authentication: Vec<ChipAuthenticationInfo>,
    /// Only the keys whose domain parameters this build implements.
    pub chip_authentication_keys: Vec<ChipAuthenticationPublicKey>,
    /// The signature algorithm identifier DG14 declares for ECDSA Active Authentication.
    pub active_authentication_algorithm: Option<Vec<u8>>,
}

impl SecurityInfos {
    /// Parses the content of EF.CardAccess: a bare `SET OF SecurityInfo`.
    pub fn from_card_access(file: &[u8]) -> Result<Self, EmrtdError> {
        Self::from_set(tlv::expect_object(file, SET)?)
    }

    /// Parses DG14: the same set wrapped in tag `6E`.
    pub fn from_dg14(file: &[u8]) -> Result<Self, EmrtdError> {
        Self::from_set(tlv::expect_object(file, 0x6E)?.child(SET)?)
    }

    fn from_set(set: Object<'_>) -> Result<Self, EmrtdError> {
        let mut infos = Self::default();
        for info in set.children()?.iter().filter(|info| info.tag == SEQUENCE) {
            let fields = info.children()?;
            let [protocol, required, optional @ ..] = fields.as_slice() else {
                return Err(EmrtdError::Malformed(
                    "SecurityInfo with fewer than two fields",
                ));
            };
            if protocol.tag != OID {
                return Err(EmrtdError::Malformed(
                    "SecurityInfo without a protocol identifier",
                ));
            }
            let optional = optional.first();
            let optional_id = optional
                .filter(|o| o.tag == INTEGER)
                .and_then(small_integer);

            if protocol.value == OID_ACTIVE_AUTHENTICATION {
                infos.active_authentication_algorithm =
                    optional.filter(|o| o.tag == OID).map(|o| o.value.to_vec());
                continue;
            }
            let Some(arcs) = protocol.value.strip_prefix(&BSI_SMARTCARD) else {
                continue;
            };
            match *arcs {
                [ARC_PACE, mapping, cipher] => {
                    let Some(mapping) = PaceMapping::from_arc(mapping) else {
                        continue;
                    };
                    let Ok(cipher) = cipher_for_oid_arc(cipher) else {
                        continue;
                    };
                    infos.pace.push(PaceInfo {
                        oid: protocol.value.to_vec(),
                        mapping,
                        cipher,
                        parameter_id: optional_id,
                    });
                }
                // PACEDomainParameterInfo: parameters this build cannot use are skipped.
                [ARC_PACE, mapping] => {
                    let Some(mapping) = PaceMapping::from_arc(mapping) else {
                        continue;
                    };
                    // PACE needs the subgroup order: PKCS #3 parameters have none.
                    let agreement = domain_parameters(required).ok().filter(|agreement| {
                        !matches!(agreement, KeyAgreement::Dh(group) if !group.has_order())
                    });
                    if let Some(agreement) = agreement {
                        infos.pace_domain_parameters.push(PaceDomainParameters {
                            mapping,
                            agreement,
                            parameter_id: optional_id,
                        });
                    }
                }
                [ARC_CA, kind @ (1 | 2), cipher] => {
                    let Ok(cipher) = cipher_for_oid_arc(cipher) else {
                        continue;
                    };
                    infos.chip_authentication.push(ChipAuthenticationInfo {
                        oid: protocol.value.to_vec(),
                        agreement: if kind == 1 {
                            ChipAuthenticationAgreement::Dh
                        } else {
                            ChipAuthenticationAgreement::Ecdh
                        },
                        cipher,
                        version: small_integer(required)
                            .ok_or(EmrtdError::Malformed("ChipAuthenticationInfo version"))?,
                        key_id: optional
                            .filter(|o| o.tag == INTEGER)
                            .map(|o| o.value.to_vec()),
                    });
                }
                [ARC_PK, 1 | 2] => {
                    // A key on domain parameters this build lacks is skipped, not fatal: the
                    // read goes on without Chip Authentication and the server grades what it
                    // receives.
                    if let Ok((agreement, public)) = public_key(required) {
                        infos
                            .chip_authentication_keys
                            .push(ChipAuthenticationPublicKey {
                                agreement,
                                public,
                                key_id: optional
                                    .filter(|o| o.tag == INTEGER)
                                    .map(|o| o.value.to_vec()),
                            });
                    }
                }
                _ => {}
            }
        }
        Ok(infos)
    }

    /// Every PACE configuration both sides support, best first: the generic mapping before Chip
    /// Authentication Mapping, then the strongest cipher, then ECDH before DH (shorter
    /// exchanges), then the larger domain parameters.
    ///
    /// DH parameters a chip spells out in a `PACEDomainParameterInfo` that are not exactly an
    /// RFC 5114 group are left out unless `trust_explicit_dh_parameters`: EF.CardAccess is not
    /// signed, and a group can pass every check on its structure and still hide a trapdoor
    /// (Fried et al., eprint 2016/961) that would let an attacker guess the CAN or MRZ offline.
    /// Explicit curves need no such policy: they are used only when they are exactly a
    /// standardized one.
    pub fn pace_protocols(&self, trust_explicit_dh_parameters: bool) -> Vec<PaceProtocol> {
        // The chip needs to be told which parameters when it holds more than one set.
        let ambiguous = self.pace.len() > 1 || !self.pace_domain_parameters.is_empty();
        let mut ranked: Vec<_> = self
            .pace
            .iter()
            .filter(|info| info.mapping.is_implemented())
            .filter_map(|info| {
                let protocol = PaceProtocol {
                    oid: info.oid.clone(),
                    agreement: self.pace_agreement(info, trust_explicit_dh_parameters)?,
                    cipher: info.cipher,
                    parameter_id: info.parameter_id.filter(|_| ambiguous),
                };
                let (ecdh, size) = match &protocol.agreement {
                    KeyAgreement::Ecdh(curve) => (true, curve.field_len()),
                    KeyAgreement::Dh(group) => (false, group.len()),
                };
                let generic = info.mapping != PaceMapping::EcdhChipAuthentication;
                let rank = (generic, cipher_rank(info.cipher), ecdh, size);
                Some((std::cmp::Reverse(rank), protocol))
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        ranked.into_iter().map(|(_, protocol)| protocol).collect()
    }

    /// The configuration to run: the best of [`Self::pace_protocols`] the reader can carry, or
    /// failing that the best one, whose run then explains what the reader lacks. See
    /// [`Self::pace_protocols`] for `trust_explicit_dh_parameters`.
    pub fn select_pace(
        &self,
        extended_length: bool,
        trust_explicit_dh_parameters: bool,
    ) -> Option<PaceProtocol> {
        let protocols = self.pace_protocols(trust_explicit_dh_parameters);
        protocols
            .iter()
            .find(|protocol| extended_length || !protocol.needs_extended_length())
            .or(protocols.first())
            .cloned()
    }

    /// The domain parameters a `PACEInfo` names: spelled out in a `PACEDomainParameterInfo`,
    /// or a standardized set.
    fn pace_agreement(
        &self,
        info: &PaceInfo,
        trust_explicit_dh_parameters: bool,
    ) -> Option<KeyAgreement> {
        let dh = info.mapping.is_dh();
        let explicit: Vec<_> = self
            .pace_domain_parameters
            .iter()
            .filter(|parameters| parameters.mapping.is_dh() == dh)
            .collect();
        let named = explicit
            .iter()
            .find(|parameters| {
                parameters.parameter_id.is_some() && parameters.parameter_id == info.parameter_id
            })
            .or(match (info.parameter_id, explicit.as_slice()) {
                (None, [only]) => Some(only),
                _ => None,
            });
        if let Some(parameters) = named {
            return match &parameters.agreement {
                KeyAgreement::Dh(group)
                    if !group.is_standardized() && !trust_explicit_dh_parameters =>
                {
                    None
                }
                agreement => Some(agreement.clone()),
            };
        }
        let id = info.parameter_id?;
        if dh {
            DhGroup::from_parameter_id(id).ok().map(KeyAgreement::Dh)
        } else {
            Curve::from_parameter_id(id).ok().map(KeyAgreement::Ecdh)
        }
    }
}

fn cipher_rank(cipher: Cipher) -> u8 {
    match cipher {
        Cipher::TripleDes => 0,
        Cipher::Aes128 => 1,
        Cipher::Aes192 => 2,
        Cipher::Aes256 => 3,
    }
}

/// A non-negative `INTEGER` up to 255: one octet, or two when DER needs a leading zero to keep
/// a value of 128 or more positive.
fn small_integer(object: &Object<'_>) -> Option<u8> {
    match object.value {
        [value] => Some(*value),
        [0x00, value] if *value >= 0x80 => Some(*value),
        _ => None,
    }
}

/// Reads the curve and point out of an EC `SubjectPublicKeyInfo`, whether the curve is named or —
/// as eMRTDs do — spelled out as explicit domain parameters.
pub fn ec_public_key(spki: &Object<'_>) -> Result<(Curve, Vec<u8>), EmrtdError> {
    let fields = spki.children()?;
    let [algorithm, key] = fields.as_slice() else {
        return Err(EmrtdError::Malformed("SubjectPublicKeyInfo shape"));
    };
    if algorithm.tag != SEQUENCE || key.tag != BIT_STRING {
        return Err(EmrtdError::Malformed("SubjectPublicKeyInfo shape"));
    }
    let parameters = algorithm.children()?;
    let parameters = parameters
        .get(1)
        .ok_or(EmrtdError::Malformed("EC key without domain parameters"))?;
    let curve = ec_domain(parameters)?;
    let [0x00, point @ ..] = key.value else {
        return Err(EmrtdError::Malformed("EC public key bit string"));
    };
    // Validates that the point is on the curve.
    curve.mul(point, &[1])?;
    Ok((curve, point.to_vec()))
}

/// The curve of `ECParameters`, named or — as eMRTDs do — spelled out.
fn ec_domain(parameters: &Object<'_>) -> Result<Curve, EmrtdError> {
    match parameters.tag {
        OID => Curve::from_named_curve(parameters.value),
        SEQUENCE => {
            // ECParameters ::= SEQUENCE { version, fieldID SEQUENCE { fieldType, prime },
            //   curve SEQUENCE { a, b, seed OPTIONAL }, base, order, cofactor OPTIONAL }
            let fields = parameters.children()?;
            let [_version, field, curve, base, order, rest @ ..] = fields.as_slice() else {
                return Err(EmrtdError::Malformed("EC domain parameters"));
            };
            let prime = field.child(INTEGER)?;
            let coefficients = curve.children()?;
            let [a, b, ..] = coefficients.as_slice() else {
                return Err(EmrtdError::Malformed("EC domain parameters"));
            };
            let cofactor = rest.first().filter(|object| object.tag == INTEGER);
            if field.tag != SEQUENCE
                || curve.tag != SEQUENCE
                || a.tag != OCTET_STRING
                || b.tag != OCTET_STRING
                || base.tag != OCTET_STRING
                || order.tag != INTEGER
            {
                return Err(EmrtdError::Malformed("EC domain parameters"));
            }
            Curve::from_explicit(
                prime.value,
                a.value,
                b.value,
                base.value,
                order.value,
                cofactor.map(|object| object.value),
            )
        }
        _ => Err(EmrtdError::Malformed("EC domain parameters")),
    }
}

/// X9.42 `DomainParameters ::= SEQUENCE { p, g, q, … }`.
fn dh_domain(parameters: &Object<'_>) -> Result<DhGroup, EmrtdError> {
    if parameters.tag != SEQUENCE {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    }
    let fields = parameters.children()?;
    let [p, g, q, ..] = fields.as_slice() else {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    };
    if [p, g, q].iter().any(|field| field.tag != INTEGER) {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    }
    DhGroup::new(p.value, g.value, q.value)
}

/// PKCS #3 `DHParameter ::= SEQUENCE { prime, base, privateValueLength OPTIONAL }`: no
/// subgroup order, so only for a Chip Authentication key, never for PACE.
fn dh_pkcs3_domain(parameters: &Object<'_>) -> Result<DhGroup, EmrtdError> {
    if parameters.tag != SEQUENCE {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    }
    let fields = parameters.children()?;
    let [p, g, rest @ ..] = fields.as_slice() else {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    };
    if [p, g].iter().any(|field| field.tag != INTEGER) {
        return Err(EmrtdError::Malformed("DH domain parameters"));
    }
    let private_value_length = rest
        .first()
        .filter(|field| field.tag == INTEGER && field.value.len() <= 2)
        .map(|field| {
            field
                .value
                .iter()
                .fold(0usize, |acc, byte| acc << 8 | *byte as usize)
        });
    DhGroup::without_order(p.value, g.value, private_value_length)
}

/// The domain parameters of an `AlgorithmIdentifier`: DH or EC.
fn domain_parameters(algorithm: &Object<'_>) -> Result<KeyAgreement, EmrtdError> {
    if algorithm.tag != SEQUENCE {
        return Err(EmrtdError::Malformed("AlgorithmIdentifier"));
    }
    let fields = algorithm.children()?;
    let [kind, parameters, ..] = fields.as_slice() else {
        return Err(EmrtdError::Malformed(
            "AlgorithmIdentifier without parameters",
        ));
    };
    match kind.value {
        value if kind.tag == OID && value == OID_DH_PUBLIC_NUMBER => {
            Ok(KeyAgreement::Dh(dh_domain(parameters)?))
        }
        value if kind.tag == OID && value == OID_DH_KEY_AGREEMENT => {
            Ok(KeyAgreement::Dh(dh_pkcs3_domain(parameters)?))
        }
        value if kind.tag == OID && value == OID_EC_PUBLIC_KEY => {
            Ok(KeyAgreement::Ecdh(ec_domain(parameters)?))
        }
        _ => Err(EmrtdError::Unsupported("domain parameter algorithm")),
    }
}

/// A Chip Authentication `SubjectPublicKeyInfo`, EC or DH, checked against its domain
/// parameters. A DH value comes back as long as `p`.
fn public_key(spki: &Object<'_>) -> Result<(KeyAgreement, Vec<u8>), EmrtdError> {
    let fields = spki.children()?;
    let [algorithm, key] = fields.as_slice() else {
        return Err(EmrtdError::Malformed("SubjectPublicKeyInfo shape"));
    };
    match domain_parameters(algorithm)? {
        KeyAgreement::Ecdh(_) => {
            let (curve, point) = ec_public_key(spki)?;
            Ok((KeyAgreement::Ecdh(curve), point))
        }
        KeyAgreement::Dh(group) => {
            // subjectPublicKey: a BIT STRING holding the INTEGER y.
            let [0x00, integer @ ..] = key.value else {
                return Err(EmrtdError::Malformed("DH public key bit string"));
            };
            if key.tag != BIT_STRING {
                return Err(EmrtdError::Malformed("SubjectPublicKeyInfo shape"));
            }
            let value = tlv::expect_object(integer, INTEGER)?.value;
            let skip = value.iter().take_while(|byte| **byte == 0).count();
            let value = &value[skip..];
            if value.len() > group.len() {
                return Err(EmrtdError::InvalidPoint);
            }
            let mut public = vec![0u8; group.len() - value.len()];
            public.extend_from_slice(value);
            // Validates the value: in the order-q subgroup for X9.42 parameters; for PKCS #3 in
            // ]1, p − 1[ and of no small order (see `DhGroup::without_order`).
            group.agree(&public, &[1])?;
            Ok((KeyAgreement::Dh(group), public))
        }
    }
}
