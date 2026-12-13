//! Passive Authentication (ICAO 9303 part 11 §5.1): EF.SOD is a CMS `SignedData` over the hashes
//! of the data groups, signed by a Document Signer whose certificate chains to the issuing
//! state's Country Signing CA.

use super::x509::Certificate;
use super::{Digest, VerifyError};
use crate::lds;
use crate::tlv::{self, Object};

const SEQUENCE: u32 = 0x30;
const SET: u32 = 0x31;
const OID: u32 = 0x06;
const INTEGER: u32 = 0x02;
const OCTET_STRING: u32 = 0x04;

const SIGNED_DATA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const ATTRIBUTE_CONTENT_TYPE: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const ATTRIBUTE_MESSAGE_DIGEST: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
/// `id-icao-mrtd-security-ldsSecurityObject` (2.23.136.1.1.1).
const LDS_SECURITY_OBJECT: [u8; 6] = [0x67, 0x81, 0x08, 0x01, 0x01, 0x01];

/// The Country Signing CA certificates the verifier trusts, DER encoded — in production, the
/// contents of the ICAO and national master lists.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    anchors: Vec<Vec<u8>>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate, rejecting what does not parse or carries an unsupported key: a store
    /// that silently holds unusable anchors turns into unexplained `UntrustedSigner` results.
    pub fn add(&mut self, der: Vec<u8>) -> Result<(), VerifyError> {
        Certificate::parse(&der)?.public_key()?;
        self.anchors.push(der);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// What Passive Authentication established.
///
/// Validity periods are reported, not enforced: a Document Signer certificate is valid for
/// months, the documents it signed for ten years, so "expired today" is the normal case. Whether
/// a document's issuance fell inside the window is policy for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveAuthentication {
    pub digest: Digest,
    /// Every data group EF.SOD covers, whether or not it was supplied.
    pub signed_data_groups: Vec<u8>,
    /// The supplied data groups, all of which matched.
    pub verified_data_groups: Vec<u8>,
    /// DER of the Document Signer certificate and of the anchor that vouched for it.
    pub document_signer: Vec<u8>,
    pub country_signer: Vec<u8>,
    pub document_signer_validity: (i64, i64),
    pub country_signer_validity: (i64, i64),
}

/// Verifies EF.SOD (the file, with its `77` wrapper) and the supplied data group files against it.
pub fn verify_passive_authentication(
    sod: &[u8],
    data_groups: &[(u8, &[u8])],
    trust: &TrustStore,
) -> Result<PassiveAuthentication, VerifyError> {
    verify_security_object(lds::sod_signed_data(sod)?, data_groups, trust, |number| {
        (1..=16).contains(&number)
    })
}

/// Passive Authentication over a DER `ContentInfo`. `valid_number` screens the numbers in the
/// security object: data groups 1 to 16 for the ICAO application, other one-byte values for the
/// CIE's IAS files.
pub(crate) fn verify_security_object(
    content_info: &[u8],
    data_groups: &[(u8, &[u8])],
    trust: &TrustStore,
    valid_number: fn(u8) -> bool,
) -> Result<PassiveAuthentication, VerifyError> {
    let content_info = tlv::expect_object(content_info, SEQUENCE)?;
    if content_info.child(OID)?.value != SIGNED_DATA {
        return Err(VerifyError::Malformed("EF.SOD is not CMS SignedData"));
    }
    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
    //                          certificates [0] OPTIONAL, crls [1] OPTIONAL, signerInfos }
    let signed_data = content_info.child(0xA0)?.child(SEQUENCE)?;
    let fields = signed_data.children()?;
    let encapsulated = fields
        .iter()
        .find(|field| field.tag == SEQUENCE)
        .ok_or(VerifyError::Malformed("SignedData without content"))?;
    if encapsulated.child(OID)?.value != LDS_SECURITY_OBJECT {
        return Err(VerifyError::ContentType);
    }
    let content = encapsulated.child(0xA0)?.child(OCTET_STRING)?.value;

    let certificates = match fields.iter().find(|field| field.tag == 0xA0) {
        Some(set) => set
            .children()?
            .into_iter()
            .filter(|object| object.tag == SEQUENCE)
            .map(Certificate::from_object)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let signer_infos = fields
        .iter()
        .rfind(|field| field.tag == SET)
        .ok_or(VerifyError::Malformed("SignedData without signer infos"))?
        .children()?;
    let [signer_info] = signer_infos.as_slice() else {
        return Err(VerifyError::Malformed(
            "EF.SOD must have exactly one signer",
        ));
    };

    let signer = verify_signer_info(signer_info, content, &certificates)?;

    // The chain is one link: Document Signer certificates are issued directly by the CSCA.
    let anchors = trust
        .anchors
        .iter()
        .map(|der| Certificate::parse(der))
        .collect::<Result<Vec<_>, _>>()?;
    let anchor = anchors
        .iter()
        .find(|anchor| signer.is_signed_by(anchor))
        .ok_or(VerifyError::UntrustedSigner)?;

    let (digest, hashes) = parse_security_object(content, valid_number)?;
    let mut verified = Vec::new();
    for (number, file) in data_groups {
        let expected = hashes
            .iter()
            .find(|(signed, _)| signed == number)
            .ok_or(VerifyError::DataGroupNotInSod(*number))?;
        if digest.hash(&[file]) != expected.1 {
            return Err(VerifyError::DataGroupHashMismatch(*number));
        }
        verified.push(*number);
    }

    Ok(PassiveAuthentication {
        digest,
        signed_data_groups: hashes.iter().map(|(number, _)| *number).collect(),
        verified_data_groups: verified,
        document_signer: signer.der.to_vec(),
        country_signer: anchor.der.to_vec(),
        document_signer_validity: (signer.not_before, signer.not_after),
        country_signer_validity: (anchor.not_before, anchor.not_after),
    })
}

/// Checks the signer info against `content` and returns the certificate that signed it.
fn verify_signer_info<'a>(
    signer_info: &Object<'_>,
    content: &[u8],
    certificates: &[Certificate<'a>],
) -> Result<Certificate<'a>, VerifyError> {
    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] OPTIONAL,
    //                          signatureAlgorithm, signature, unsignedAttrs [1] OPTIONAL }
    let fields = signer_info.children()?;
    let [_version, sid, digest_algorithm, rest @ ..] = fields.as_slice() else {
        return Err(VerifyError::Malformed("SignerInfo shape"));
    };
    let (signed_attributes, rest) = match rest {
        [attributes, rest @ ..] if attributes.tag == 0xA0 => (Some(attributes), rest),
        rest => (None, rest),
    };
    let [signature_algorithm, signature, ..] = rest else {
        return Err(VerifyError::Malformed("SignerInfo shape"));
    };
    if signer_info.tag != SEQUENCE
        || digest_algorithm.tag != SEQUENCE
        || signature_algorithm.tag != SEQUENCE
        || signature.tag != OCTET_STRING
    {
        return Err(VerifyError::Malformed("SignerInfo shape"));
    }
    let digest = Digest::from_oid(digest_algorithm.child(OID)?.value)?;

    let signer = certificates
        .iter()
        .find(|certificate| match sid.tag {
            // IssuerAndSerialNumber
            SEQUENCE => sid.children().is_ok_and(|id| {
                matches!(id.as_slice(), [issuer, serial]
                    if issuer.raw == certificate.issuer.raw && serial.raw == certificate.serial.raw)
            }),
            // [0] SubjectKeyIdentifier
            0x80 => certificate.subject_key_identifier == Some(sid.value),
            _ => false,
        })
        .ok_or(VerifyError::NoSignerCertificate)?;

    let message = match signed_attributes {
        Some(attributes) => {
            let attribute = |oid: &[u8]| -> Result<Object<'_>, VerifyError> {
                for attribute in attributes.children()? {
                    if attribute.child(OID)?.value == oid {
                        let values = attribute.child(SET)?.children()?;
                        let [value] = values.as_slice() else {
                            return Err(VerifyError::SignedAttributes);
                        };
                        return Ok(*value);
                    }
                }
                Err(VerifyError::SignedAttributes)
            };
            if attribute(&ATTRIBUTE_CONTENT_TYPE)?.value != LDS_SECURITY_OBJECT
                || attribute(&ATTRIBUTE_MESSAGE_DIGEST)?.value != digest.hash(&[content])
            {
                return Err(VerifyError::SignedAttributes);
            }
            // The signature covers the attributes as a universal SET OF, not under the
            // implicit [0] they are transmitted with (RFC 5652 §5.4).
            let mut der = attributes.raw.to_vec();
            der[0] = SET as u8;
            der
        }
        None => content.to_vec(),
    };

    signer
        .public_key()?
        .verify(signature_algorithm, Some(digest), &message, signature.value)?;
    Ok(signer.clone())
}

/// `(data group number, hash)` pairs in EF.SOD order.
type DataGroupHashes = Vec<(u8, Vec<u8>)>;

/// `LDSSecurityObject ::= SEQUENCE { version, hashAlgorithm, dataGroupHashValues, … }`. Numbers
/// are read as the single content byte of their INTEGER: the CIE writes `A1` and `A5` that way,
/// which strict DER would take for negative values.
fn parse_security_object(
    content: &[u8],
    valid_number: fn(u8) -> bool,
) -> Result<(Digest, DataGroupHashes), VerifyError> {
    let fields = tlv::expect_object(content, SEQUENCE)?.children()?;
    let [_version, algorithm, hashes, ..] = fields.as_slice() else {
        return Err(VerifyError::Malformed("LDSSecurityObject shape"));
    };
    let digest = Digest::from_oid(algorithm.child(OID)?.value)?;
    let mut out = Vec::new();
    for entry in hashes.children()? {
        let number = entry.child(INTEGER)?.value;
        let hash = entry.child(OCTET_STRING)?.value;
        let &[number] = number else {
            return Err(VerifyError::Malformed("data group number"));
        };
        if !valid_number(number) {
            return Err(VerifyError::Malformed("data group number"));
        }
        if hash.len() != digest.output_len() {
            return Err(VerifyError::Malformed("data group hash length"));
        }
        out.push((number, hash.to_vec()));
    }
    Ok((digest, out))
}
