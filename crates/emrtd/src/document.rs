//! One complete read of a document: access control, the elementary files, Chip and Active
//! Authentication. Keep the document on the reader throughout the exchange.
//!
//! With the verifier and the reader on different machines (CAN + NFC or MRZ + NFC in an app,
//! the backend deciding):
//!
//! 1. the verifier draws [`new_challenge`] and keeps it;
//! 2. the reader passes it in [`ReadOptions`] to [`read`] and sends back
//!    [`DocumentRead::encode`];
//! 3. the verifier runs [`DocumentRead::decode`] and `verify::verify_document` against the
//!    challenge it kept, never one the reader reports.

use crate::access_key::AccessKey;
use crate::chip_auth::{self, ChipAuthenticationOutcome};
use crate::error::EmrtdError;
use crate::lds::{self, Com};
use crate::reader::{self, file_id};
use crate::security_info::SecurityInfos;
use crate::sm::SecureMessaging;
use crate::tlv;
use crate::transport::{ApduTransport, Entropy};
use crate::{active_auth, bac, pace};

/// The length of an Active Authentication challenge (ICAO 9303 part 11 §6.1).
pub const CHALLENGE_LENGTH: usize = 8;

/// A fresh Active Authentication challenge. Whoever verifies the signature draws it, keeps it
/// and uses it once.
pub fn new_challenge<E: Entropy + ?Sized>(
    entropy: &mut E,
) -> Result<[u8; CHALLENGE_LENGTH], EmrtdError> {
    let mut challenge = [0; CHALLENGE_LENGTH];
    entropy.fill(&mut challenge)?;
    Ok(challenge)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessProtocol {
    Bac,
    PaceMrz,
    PaceCan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOptions {
    /// Largest response the reader carries in one exchange, status word included.
    pub max_response_length: usize,
    /// The reader can carry extended-length APDUs. Used for Active Authentication, whose RSA-2048
    /// signature does not fit a protected short response.
    pub extended_length: bool,
    /// Also read files with extended-length APDUs. Far fewer round trips, but a chip that lacks
    /// them answers `6700` and the session is lost — leave off unless the chip is known to cope.
    pub extended_length_reads: bool,
    /// The verifier's challenge for Active Authentication; none skips it.
    pub active_authentication_challenge: Option<[u8; 8]>,
    /// Data groups to read besides DG14 and DG15, which the protocols above need.
    pub data_groups: Vec<u8>,
    /// Run PACE on DH parameters the chip spells out in EF.CardAccess even when they are not an
    /// RFC 5114 group. Off by default: EF.CardAccess is unsigned, and such a group may hide a
    /// trapdoor that exposes the CAN or MRZ to offline guessing. Turn on only for documents
    /// whose proprietary parameters are known.
    pub trust_explicit_dh_parameters: bool,
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self {
            max_response_length: 0x100,
            extended_length: false,
            extended_length_reads: false,
            active_authentication_challenge: None,
            data_groups: vec![1, 2],
            trust_explicit_dh_parameters: false,
        }
    }
}

/// Everything read, as raw file bytes: the verifier hashes them against EF.SOD, so they must
/// reach it untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentRead {
    pub access_protocol: AccessProtocol,
    pub card_access: Option<Vec<u8>>,
    pub com: Vec<u8>,
    pub sod: Vec<u8>,
    /// `(data group number, file)`, in the order read.
    pub data_groups: Vec<(u8, Vec<u8>)>,
    pub chip_authentication: Option<ChipAuthenticationOutcome>,
    /// The signature over `active_authentication_challenge`.
    pub active_authentication: Option<Vec<u8>>,
}

/// [`DocumentRead::encode`]: a version, then the fields in the order of the struct, each a
/// single-byte-tag TLV. Optional fields are left out; a data group is its number and its file;
/// the Chip Authentication record nests its own fields. The version travels under a tag of its
/// own, so that the encoding of a NIS read is never taken for a document.
mod encoding {
    pub const VERSION: u8 = 1;
    pub const TAG_VERSION: u8 = 0xC1;
    pub const TAG_ACCESS_PROTOCOL: u8 = 0x81;
    pub const TAG_CARD_ACCESS: u8 = 0x82;
    pub const TAG_COM: u8 = 0x83;
    pub const TAG_SOD: u8 = 0x84;
    pub const TAG_DATA_GROUP: u8 = 0x85;
    pub const TAG_CHIP_AUTHENTICATION: u8 = 0xA6;
    pub const TAG_ACTIVE_AUTHENTICATION: u8 = 0x87;

    pub const TAG_OID: u8 = 0x80;
    pub const TAG_KEY_ID: u8 = 0x81;
    pub const TAG_CHIP_PUBLIC_KEY: u8 = 0x82;
    pub const TAG_TERMINAL_PUBLIC_KEY: u8 = 0x83;
}

impl AccessProtocol {
    fn code(self) -> u8 {
        match self {
            Self::Bac => 0,
            Self::PaceMrz => 1,
            Self::PaceCan => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        [Self::Bac, Self::PaceMrz, Self::PaceCan]
            .into_iter()
            .find(|protocol| protocol.code() == code)
    }
}

impl DocumentRead {
    /// What the reader sends the verifier: the files and the protocol records exactly as read,
    /// nothing derived from them, and neither the access key nor the challenge.
    pub fn encode(&self) -> Vec<u8> {
        use encoding::*;
        let mut out = tlv::encode(TAG_VERSION, &[VERSION]);
        out.extend(tlv::encode(
            TAG_ACCESS_PROTOCOL,
            &[self.access_protocol.code()],
        ));
        if let Some(card_access) = &self.card_access {
            out.extend(tlv::encode(TAG_CARD_ACCESS, card_access));
        }
        out.extend(tlv::encode(TAG_COM, &self.com));
        out.extend(tlv::encode(TAG_SOD, &self.sod));
        for (number, file) in &self.data_groups {
            out.extend(tlv::encode(
                TAG_DATA_GROUP,
                &[&[*number][..], file].concat(),
            ));
        }
        if let Some(outcome) = &self.chip_authentication {
            let mut record = tlv::encode(TAG_OID, &outcome.oid);
            if let Some(key_id) = &outcome.key_id {
                record.extend(tlv::encode(TAG_KEY_ID, key_id));
            }
            record.extend(tlv::encode(TAG_CHIP_PUBLIC_KEY, &outcome.chip_public_key));
            record.extend(tlv::encode(
                TAG_TERMINAL_PUBLIC_KEY,
                &outcome.terminal_public_key,
            ));
            out.extend(tlv::encode(TAG_CHIP_AUTHENTICATION, &record));
        }
        if let Some(signature) = &self.active_authentication {
            out.extend(tlv::encode(TAG_ACTIVE_AUTHENTICATION, signature));
        }
        out
    }

    /// The inverse of [`DocumentRead::encode`]. Strict: one version, every field at most once
    /// and in order, no data group twice.
    pub fn decode(encoded: &[u8]) -> Result<Self, EmrtdError> {
        use encoding::*;
        const MALFORMED: EmrtdError = EmrtdError::Malformed("document read encoding");
        let fields = tlv::parse(encoded)?;
        let mut fields = fields.as_slice();
        // The next field if it carries `tag`, which then is consumed.
        let mut take = |tag: u8| match fields {
            [(found, value), rest @ ..] if *found == tag => {
                fields = rest;
                Some(*value)
            }
            _ => None,
        };

        match take(TAG_VERSION) {
            Some([VERSION]) => {}
            Some([_]) => return Err(EmrtdError::Unsupported("document read encoding version")),
            _ => return Err(MALFORMED),
        }
        let access_protocol = match take(TAG_ACCESS_PROTOCOL) {
            Some([code]) => AccessProtocol::from_code(*code).ok_or(MALFORMED)?,
            _ => return Err(MALFORMED),
        };
        let card_access = take(TAG_CARD_ACCESS).map(<[u8]>::to_vec);
        let com = take(TAG_COM).ok_or(MALFORMED)?.to_vec();
        let sod = take(TAG_SOD).ok_or(MALFORMED)?.to_vec();
        let mut data_groups: Vec<(u8, Vec<u8>)> = Vec::new();
        while let Some(group) = take(TAG_DATA_GROUP) {
            let (number, file) = group.split_first().ok_or(MALFORMED)?;
            if file.is_empty() || data_groups.iter().any(|(read, _)| read == number) {
                return Err(MALFORMED);
            }
            data_groups.push((*number, file.to_vec()));
        }
        let chip_authentication = match take(TAG_CHIP_AUTHENTICATION) {
            None => None,
            Some(record) => Some(match tlv::parse(record)?.as_slice() {
                [
                    (TAG_OID, oid),
                    key_id @ ..,
                    (TAG_CHIP_PUBLIC_KEY, chip_public_key),
                    (TAG_TERMINAL_PUBLIC_KEY, terminal_public_key),
                ] => ChipAuthenticationOutcome {
                    oid: oid.to_vec(),
                    key_id: match key_id {
                        [] => None,
                        [(TAG_KEY_ID, key_id)] => Some(key_id.to_vec()),
                        _ => return Err(MALFORMED),
                    },
                    chip_public_key: chip_public_key.to_vec(),
                    terminal_public_key: terminal_public_key.to_vec(),
                },
                _ => return Err(MALFORMED),
            }),
        };
        let active_authentication = take(TAG_ACTIVE_AUTHENTICATION).map(<[u8]>::to_vec);
        if !fields.is_empty() || com.is_empty() || sod.is_empty() {
            return Err(MALFORMED);
        }
        Ok(Self {
            access_protocol,
            card_access,
            com,
            sod,
            data_groups,
            chip_authentication,
            active_authentication,
        })
    }
}

/// EF.CardAccess, under the master file. Some chips start with another application selected and
/// answer the first try with an error: the master file is then selected and the read tried again.
fn read_card_access<T: ApduTransport + ?Sized>(
    transport: &mut T,
    plain_read: u16,
) -> Option<Vec<u8>> {
    reader::read_file(transport, None, file_id::EF_CARD_ACCESS, plain_read)
        .or_else(|_| {
            reader::select_master_file(transport)?;
            reader::read_file(transport, None, file_id::EF_CARD_ACCESS, plain_read)
        })
        .ok()
}

/// Reads a document. PACE runs when EF.CardAccess advertises a configuration this build
/// implements; otherwise BAC, which needs the MRZ key.
pub fn read<T, E>(
    transport: &mut T,
    entropy: &mut E,
    key: &AccessKey,
    options: &ReadOptions,
) -> Result<DocumentRead, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    let plain_read = options.max_response_length.clamp(3, 0x100) as u16 - 2;
    // A missing or unreadable EF.CardAccess means a BAC-only document, not a failure.
    let card_access = read_card_access(transport, plain_read);
    let pace = card_access
        .as_deref()
        .and_then(|file| SecurityInfos::from_card_access(file).ok())
        .and_then(|infos| {
            infos.select_pace(
                options.extended_length,
                options.trust_explicit_dh_parameters,
            )
        });

    let (mut sm, access_protocol) = match (pace, key) {
        (Some(protocol), _) => {
            let mut sm = pace::run(transport, entropy, key, &protocol, options.extended_length)?;
            reader::select_application(transport, Some(&mut sm))?;
            let protocol = match key {
                AccessKey::Mrz(_) => AccessProtocol::PaceMrz,
                AccessKey::Can(_) => AccessProtocol::PaceCan,
            };
            (sm, protocol)
        }
        (None, AccessKey::Mrz(_)) => {
            reader::select_application(transport, None)?;
            (
                bac::authenticate(transport, entropy, key)?,
                AccessProtocol::Bac,
            )
        }
        (None, AccessKey::Can(_)) if card_access.is_none() => {
            return Err(EmrtdError::Unsupported(
                "the chip has no readable EF.CardAccess, so no PACE for a CAN",
            ));
        }
        (None, AccessKey::Can(_)) => {
            return Err(EmrtdError::Unsupported(
                "the chip offers no PACE suite this build implements for a CAN",
            ));
        }
    };
    sm.set_extended_length(options.extended_length);

    let limit = if options.extended_length && options.extended_length_reads {
        options.max_response_length
    } else {
        options.max_response_length.min(0x100)
    };
    // The read size follows the session: Chip Authentication may change the cipher block.
    let read_file = |transport: &mut T, sm: &mut SecureMessaging, id: u16| {
        let max_read = sm.max_plain_le(limit);
        reader::read_file(transport, Some(sm), id, max_read)
    };

    let com = read_file(transport, &mut sm, file_id::EF_COM)?;
    let present = Com::parse(&com)?;
    let mut data_groups = Vec::new();

    // Chip Authentication first: what follows is then read under keys only the genuine chip has.
    let mut chip_authentication = None;
    if present.has(14) {
        let dg14 = read_file(transport, &mut sm, file_id::EF_DG14)?;
        if let Ok(infos) = SecurityInfos::from_dg14(&dg14) {
            chip_authentication = chip_auth::authenticate(transport, entropy, &mut sm, &infos)?;
        }
        data_groups.push((14, dg14));
    }

    let sod = read_file(transport, &mut sm, file_id::EF_SOD)?;
    let wanted = options
        .data_groups
        .iter()
        .copied()
        .chain(present.has(15).then_some(15));
    for data_group in wanted {
        if !present.has(data_group) || data_groups.iter().any(|(read, _)| *read == data_group) {
            continue;
        }
        let id = lds::data_group_file_id(data_group)
            .ok_or(EmrtdError::Unsupported("data group number"))?;
        let file = read_file(transport, &mut sm, id)?;
        data_groups.push((data_group, file));
    }

    let active_authentication = match options.active_authentication_challenge {
        Some(challenge) if present.has(15) => Some(active_auth::internal_authenticate(
            transport, &mut sm, &challenge,
        )?),
        _ => None,
    };

    Ok(DocumentRead {
        access_protocol,
        card_access,
        com,
        sod,
        data_groups,
        chip_authentication,
        active_authentication,
    })
}
