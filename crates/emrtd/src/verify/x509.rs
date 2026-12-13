//! The few parts of an X.509 certificate chain validation needs.

use super::VerifyError;
use super::signature::PublicKey;
use crate::tlv::{self, Object};

const SEQUENCE: u32 = 0x30;
const SUBJECT_KEY_IDENTIFIER: [u8; 3] = [0x55, 0x1D, 0x0E];

/// A certificate, borrowed from its DER encoding.
#[derive(Debug, Clone)]
pub struct Certificate<'a> {
    /// The whole certificate, as encoded.
    pub der: &'a [u8],
    tbs: Object<'a>,
    signature_algorithm: Object<'a>,
    signature: &'a [u8],
    /// `serialNumber`, `issuer`, `subject` as encoded, for byte-wise comparison: two names are the
    /// same when their encodings are, which is what ICAO 9303 part 12 asks of issuers.
    pub serial: Object<'a>,
    pub issuer: Object<'a>,
    pub subject: Object<'a>,
    /// Seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
    spki: Object<'a>,
    pub subject_key_identifier: Option<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    pub fn parse(der: &'a [u8]) -> Result<Self, VerifyError> {
        Self::from_object(tlv::expect_object(der, SEQUENCE)?)
    }

    pub(crate) fn from_object(certificate: Object<'a>) -> Result<Self, VerifyError> {
        let parts = certificate.children()?;
        let [tbs, signature_algorithm, signature] = parts.as_slice() else {
            return Err(VerifyError::Malformed("Certificate shape"));
        };
        if tbs.tag != SEQUENCE || signature_algorithm.tag != SEQUENCE || signature.tag != 0x03 {
            return Err(VerifyError::Malformed("Certificate shape"));
        }
        let [0x00, signature @ ..] = signature.value else {
            return Err(VerifyError::Malformed("certificate signature bit string"));
        };

        let fields = tbs.children()?;
        // `version` is an optional leading [0]; v1 certificates omit it.
        let fields = match fields.as_slice() {
            [version, rest @ ..] if version.tag == 0xA0 => rest,
            all => all,
        };
        let [
            serial,
            signed_algorithm,
            issuer,
            validity,
            subject,
            spki,
            extensions @ ..,
        ] = fields
        else {
            return Err(VerifyError::Malformed("TBSCertificate shape"));
        };
        // RFC 5280 §4.1.1.2: the algorithm outside the signature must be the one inside it, or
        // the unsigned copy could steer verification.
        if signed_algorithm.raw != signature_algorithm.raw {
            return Err(VerifyError::Malformed(
                "certificate signature algorithms differ",
            ));
        }
        let times = validity.children()?;
        let [not_before, not_after] = times.as_slice() else {
            return Err(VerifyError::Malformed("Validity shape"));
        };

        let mut subject_key_identifier = None;
        if let Some(extensions) = extensions.iter().find(|field| field.tag == 0xA3) {
            for extension in extensions.child(SEQUENCE)?.children()? {
                let fields = extension.children()?;
                let (Some(id), Some(value)) = (fields.first(), fields.last()) else {
                    continue;
                };
                if id.value == SUBJECT_KEY_IDENTIFIER {
                    // extnValue OCTET STRING { KeyIdentifier OCTET STRING }
                    subject_key_identifier = Some(tlv::expect_object(value.value, 0x04)?.value);
                }
            }
        }

        Ok(Self {
            der: certificate.raw,
            tbs: *tbs,
            signature_algorithm: *signature_algorithm,
            signature,
            serial: *serial,
            issuer: *issuer,
            subject: *subject,
            not_before: parse_time(not_before)?,
            not_after: parse_time(not_after)?,
            spki: *spki,
            subject_key_identifier,
        })
    }

    pub fn public_key(&self) -> Result<PublicKey, VerifyError> {
        PublicKey::from_spki(&self.spki)
    }

    /// Whether `issuer` signed this certificate: names match and the signature verifies.
    pub fn is_signed_by(&self, issuer: &Certificate<'_>) -> bool {
        self.issuer.raw == issuer.subject.raw
            && issuer
                .public_key()
                .and_then(|key| {
                    key.verify(
                        &self.signature_algorithm,
                        None,
                        self.tbs.raw,
                        self.signature,
                    )
                })
                .is_ok()
    }
}

/// The text of the first attribute of this type in a `Name`, `55 04 03` for the common name say.
/// For reading a subject, not for comparing names: the string type is not looked at.
pub fn name_attribute(name: &Object<'_>, attribute_type: &[u8]) -> Option<String> {
    name.children()
        .ok()?
        .iter()
        .flat_map(|rdn| rdn.children().unwrap_or_default())
        .find_map(|attribute| match attribute.children().ok()?.as_slice() {
            [oid, value] if oid.value == attribute_type => {
                Some(String::from_utf8_lossy(value.value).into_owned())
            }
            _ => None,
        })
}

/// `UTCTime` (`YYMMDDHHMMSSZ`, pivot at 50) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`).
fn parse_time(time: &Object<'_>) -> Result<i64, VerifyError> {
    const BAD: VerifyError = VerifyError::Malformed("certificate validity time");
    let text = std::str::from_utf8(time.value).map_err(|_| BAD)?;
    let text = text.strip_suffix('Z').ok_or(BAD)?;
    let number = |range: std::ops::Range<usize>| -> Result<i64, VerifyError> {
        text.get(range)
            .and_then(|digits| digits.parse().ok())
            .ok_or(BAD)
    };
    let (year, rest) = match (time.tag, text.len()) {
        (0x17, 12) => {
            let year = number(0..2)?;
            (if year < 50 { 2000 + year } else { 1900 + year }, 2)
        }
        (0x18, 14) => (number(0..4)?, 4),
        _ => return Err(BAD),
    };
    let (month, day) = (number(rest..rest + 2)?, number(rest + 2..rest + 4)?);
    let (hour, minute, second) = (
        number(rest + 4..rest + 6)?,
        number(rest + 6..rest + 8)?,
        number(rest + 8..rest + 10)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(BAD);
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}
