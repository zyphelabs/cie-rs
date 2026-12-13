//! Read an Italian electronic identity card (CIE) over an ISO 7816 transport.
//!
//! A successful read gives **unverified** data. With the `verify` feature, use
//! `verify::verify_document` or `verify::verify_nis` with independently trusted CSCAs.
//!
//! ```no_run
//! use cie::{ApduTransport, Cie, Error};
//!
//! fn read(transport: &mut impl ApduTransport, can: &str) -> Result<(), Error> {
//!     let document = Cie::new(transport).read_with_can(can)?;
//!     let portraits = document.portraits()?;
//!     println!("Portraits read: {}", portraits.len());
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]

use cie_emrtd::access_key::AccessKey;
use cie_emrtd::document::{self, ReadOptions};
use cie_emrtd::{OsEntropy, lds, nis};
use cie_mrz::{MrzFormat, MrzValidation, validate_mrz};

pub use cie_emrtd::document::DocumentRead;
pub use cie_emrtd::lds::{FaceImage, ImageFormat};
pub use cie_emrtd::nis::NisRead;
#[cfg(feature = "verify")]
pub use cie_emrtd::verify;
pub use cie_emrtd::{ApduTransport, EmrtdError};
pub use cie_mrz::MrzData;

#[cfg(feature = "pcsc")]
mod pcsc_transport;
#[cfg(feature = "pcsc")]
pub use pcsc_transport::PcscTransport;

/// Generate a fresh challenge for local Active Authentication.
/// For remote verification, use a challenge created by the remote verifier instead.
pub fn document_challenge() -> Result<[u8; 8], Error> {
    Ok(document::new_challenge(&mut OsEntropy)?)
}

/// Generate an independent challenge for local NIS verification.
pub fn nis_challenge() -> Result<[u8; 16], Error> {
    Ok(nis::new_challenge(&mut OsEntropy)?)
}

/// Failures during reading or parsing. Validation errors omit the supplied CAN.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the CAN must be exactly six ASCII digits")]
    InvalidCan,
    #[error("DG1 is missing or does not contain a valid Italian TD1 MRZ")]
    InvalidMrz,
    #[error(transparent)]
    Chip(#[from] EmrtdError),
}

/// A reader borrowing an already connected card. Keep the card in place for one operation.
pub struct Cie<'a, T: ?Sized> {
    transport: &'a mut T,
    options: ReadOptions,
}

impl<'a, T: ApduTransport + ?Sized> Cie<'a, T> {
    /// Allow extended commands for DH-2048 PACE. File reads still use short APDUs.
    pub fn new(transport: &'a mut T) -> Self {
        Self {
            transport,
            options: ReadOptions {
                extended_length: true,
                ..ReadOptions::default()
            },
        }
    }

    /// Set transport limits. The maximum response length includes both status bytes.
    pub fn reader_limits(mut self, max_response_length: usize, extended_length: bool) -> Self {
        self.options.max_response_length = max_response_length;
        self.options.extended_length = extended_length;
        self
    }

    /// Skip the portrait file (DG2) if only the MRZ fields are needed.
    pub fn without_portrait(mut self) -> Self {
        self.options.data_groups = vec![1];
        self
    }

    /// Request Active Authentication if the chip supports it. The verifier must generate
    /// a fresh challenge, keep it and check the response against that same challenge.
    pub fn active_authentication(mut self, challenge: [u8; 8]) -> Self {
        self.options.active_authentication_challenge = Some(challenge);
        self
    }

    /// Open the ICAO application with PACE and read DG1 and, by default, DG2.
    pub fn read_with_can(&mut self, can: &str) -> Result<Document, Error> {
        let read = document::read(
            self.transport,
            &mut OsEntropy,
            &can_key(can)?,
            &self.options,
        )?;
        Document::try_from(read)
    }

    /// Read the IAS application without a CAN. Supply a fresh 8–64 byte verifier challenge.
    pub fn read_nis(&mut self, challenge: &[u8]) -> Result<Nis, Error> {
        let max_read = (self.options.max_response_length.clamp(3, 258) - 2) as u16;
        Nis::try_from(nis::read(self.transport, challenge, max_read)?)
    }

    /// Read both applications on one tap. A failed NIS read preserves the document.
    /// No signature binds the NIS to the document. Use distinct challenges for each.
    pub fn read_with_can_and_nis(
        &mut self,
        can: &str,
        nis_challenge: &[u8],
    ) -> Result<CombinedRead, Error> {
        let read = cie_emrtd::cie::read(
            self.transport,
            &mut OsEntropy,
            &can_key(can)?,
            &self.options,
            nis_challenge,
        )?;
        Ok(CombinedRead {
            document: Document::try_from(read.document)?,
            nis: read.nis.map_err(Error::from).and_then(Nis::try_from),
        })
    }
}

fn can_key(can: &str) -> Result<AccessKey, Error> {
    if can.len() != 6 || !can.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidCan);
    }
    Ok(AccessKey::Can(can.to_owned()))
}

/// Check-digit validated fields, still unverified until the issuer signature is checked.
pub struct Document {
    /// Primary identifier, transliterated as printed in the MRZ.
    pub surname: String,
    /// Secondary identifiers, separated by spaces. May be truncated on the card.
    pub name: String,
    /// Document number, nationality, birth date and expiry in their MRZ representation.
    pub mrz: MrzData,
    /// Original signed files and protocol outcomes for verification or encoding.
    pub raw: DocumentRead,
}

impl TryFrom<DocumentRead> for Document {
    type Error = Error;

    fn try_from(raw: DocumentRead) -> Result<Self, Error> {
        let dg1 = group(&raw, 1).ok_or(Error::InvalidMrz)?;
        let lines = lds::mrz_lines(&lds::parse_dg1(dg1)?);
        let MrzValidation::Valid(mrz) = validate_mrz(&lines) else {
            return Err(Error::InvalidMrz);
        };
        if mrz.format != MrzFormat::Td1 || mrz.issuing_state != "ITA" {
            return Err(Error::InvalidMrz);
        }
        let names = &lines[2];
        let (surname, name) = names.split_once("<<").unwrap_or((names, ""));
        Ok(Self {
            surname: surname.trim_end_matches('<').replace('<', " "),
            name: name.trim_end_matches('<').replace('<', " "),
            mrz,
            raw,
        })
    }
}

fn group(raw: &DocumentRead, number: u8) -> Option<&[u8]> {
    raw.data_groups
        .iter()
        .find(|(n, _)| *n == number)
        .map(|(_, file)| file.as_slice())
}

impl Document {
    /// Extract encoded JPEG or JPEG 2000 images on demand. Empty if DG2 was not read.
    pub fn portraits(&self) -> Result<Vec<FaceImage>, Error> {
        match group(&self.raw, 2) {
            Some(file) => Ok(lds::parse_dg2(file)?),
            None => Ok(Vec::new()),
        }
    }
}

/// A services identifier and the evidence needed to verify it.
pub struct Nis {
    /// Twelve ASCII digits, including any leading zeroes.
    pub number: String,
    pub raw: NisRead,
}

impl TryFrom<NisRead> for Nis {
    type Error = Error;

    fn try_from(raw: NisRead) -> Result<Self, Error> {
        Ok(Self {
            number: nis::nis(&raw.id_servizi)?,
            raw,
        })
    }
}

/// Separate outcomes of a single tap.
pub struct CombinedRead {
    pub document: Document,
    pub nis: Result<Nis, Error>,
}
