//! The Numero Identificativo Servizi of the Italian CIE 3.0: a 12-digit card identifier for
//! pinless services (turnstiles, badges), readable without CAN or PIN from the card's IAS
//! application rather than the ICAO one.
//!
//! Three transparent files and one signature, as in the Ministry's `cie-nis-*-sdk`
//! implementations and the "Manuale di integrazione per servizi basati sul NIS":
//!
//! * `EF.ID_Servizi` (`1001`): the NIS, 12 ASCII digits;
//! * `EF.Servizi_Int.Kpub` (`1005`): a PKCS#1 `RSAPublicKey`, followed by filler;
//! * `EF.SOD` (`1006`): a CMS `SignedData` over the SHA-256 of both, numbered `A1` and `A5`;
//! * `INTERNAL AUTHENTICATE`: the chip signs a challenge with the private half of `1005`.
//!
//! A service stores the NIS and `H(KPUB)` (see [`public_key_hash`]) at enrollment; on access it
//! checks the pair and the Internal Authentication. This module only reads: verification is in
//! `verify::nis`.
//!
//! Remote enrollment, with the verifier and the reader on different machines:
//!
//! 1. the verifier draws [`new_challenge`] and keeps it;
//! 2. the reader passes it to [`read`] and sends back [`NisRead::encode`];
//! 3. the verifier runs [`NisRead::decode`] and `verify::verify_nis` against the challenge it
//!    kept, never one the reader reports.

use std::ops::RangeInclusive;

use sha2::{Digest as _, Sha256};

use crate::error::EmrtdError;
use crate::ias::{self, sod_number};
use crate::sm::Command;
use crate::tlv;
use crate::transport::{ApduTransport, Entropy, expect_ok};

pub use crate::ias::{CIE_AID, IAS_AID, NIS_LENGTH, file_id};

/// The numbers EF.SOD gives `EF.ID_Servizi` and `EF.Servizi_Int.Kpub` in place of data groups.
pub const SOD_NUMBER_ID_SERVIZI: u8 = sod_number::ID_SERVIZI;
pub const SOD_NUMBER_PUBLIC_KEY: u8 = sod_number::SERVIZI_INT_KPUB;

/// The challenge lengths `INTERNAL AUTHENTICATE` takes here.
pub const CHALLENGE_LENGTHS: RangeInclusive<usize> = 8..=64;
/// The length of a [`new_challenge`].
pub const CHALLENGE_LENGTH: usize = 16;

/// A fresh Internal Authentication challenge. Whoever verifies the signature draws it, keeps it
/// and uses it once.
pub fn new_challenge<E: Entropy + ?Sized>(
    entropy: &mut E,
) -> Result<[u8; CHALLENGE_LENGTH], EmrtdError> {
    let mut challenge = [0; CHALLENGE_LENGTH];
    entropy.fill(&mut challenge)?;
    Ok(challenge)
}

/// The files and the signature, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NisRead {
    pub id_servizi: Vec<u8>,
    pub public_key: Vec<u8>,
    pub sod: Vec<u8>,
    /// The chip's signature over the challenge passed to [`read`].
    pub internal_authentication: Vec<u8>,
}

/// [`NisRead::encode`]: a version, then the four fields in order, each a single-byte-tag TLV.
mod encoding {
    pub const VERSION: u8 = 1;
    pub const TAG_VERSION: u8 = 0x80;
    pub const TAG_ID_SERVIZI: u8 = 0x81;
    pub const TAG_PUBLIC_KEY: u8 = 0x82;
    pub const TAG_SOD: u8 = 0x83;
    pub const TAG_INTERNAL_AUTHENTICATION: u8 = 0x84;
}

impl NisRead {
    /// What the reader sends the verifier: the files and the signature exactly as read, nothing
    /// derived from them.
    pub fn encode(&self) -> Vec<u8> {
        use encoding::*;
        [
            tlv::encode(TAG_VERSION, &[VERSION]),
            tlv::encode(TAG_ID_SERVIZI, &self.id_servizi),
            tlv::encode(TAG_PUBLIC_KEY, &self.public_key),
            tlv::encode(TAG_SOD, &self.sod),
            tlv::encode(TAG_INTERNAL_AUTHENTICATION, &self.internal_authentication),
        ]
        .concat()
    }

    /// The inverse of [`NisRead::encode`]. Strict: one version, every field once, in order.
    pub fn decode(encoded: &[u8]) -> Result<Self, EmrtdError> {
        use encoding::*;
        match tlv::parse(encoded)?.as_slice() {
            [
                (TAG_VERSION, [VERSION]),
                (TAG_ID_SERVIZI, id_servizi),
                (TAG_PUBLIC_KEY, public_key),
                (TAG_SOD, sod),
                (TAG_INTERNAL_AUTHENTICATION, internal_authentication),
            ] if [id_servizi, public_key, sod, internal_authentication]
                .iter()
                .all(|field| !field.is_empty()) =>
            {
                Ok(Self {
                    id_servizi: id_servizi.to_vec(),
                    public_key: public_key.to_vec(),
                    sod: sod.to_vec(),
                    internal_authentication: internal_authentication.to_vec(),
                })
            }
            [(TAG_VERSION, [version]), ..] if *version != VERSION => {
                Err(EmrtdError::Unsupported("NIS read encoding version"))
            }
            _ => Err(EmrtdError::Malformed("NIS read encoding")),
        }
    }
}

/// Reads the three files and runs Internal Authentication over `challenge`, which must be
/// 8 to 64 bytes and should come from whoever verifies the signature. `max_read` is the largest
/// `READ BINARY` the radio carries, at most 256.
pub fn read<T: ApduTransport + ?Sized>(
    transport: &mut T,
    challenge: &[u8],
    max_read: u16,
) -> Result<NisRead, EmrtdError> {
    if !CHALLENGE_LENGTHS.contains(&challenge.len()) {
        return Err(EmrtdError::Unsupported(
            "Internal Authentication challenge outside 8 to 64 bytes",
        ));
    }
    ias::select_application(transport)?;
    // The IAS files carry no length the reader could trust up front (`EF.ID_Servizi` is not even
    // TLV), so each is read until the chip says the end is reached.
    let mut read_file = |id| ias::read_file(transport, id, max_read);
    let id_servizi = read_file(file_id::ID_SERVIZI)?;
    let public_key = read_file(file_id::SERVIZI_INT_KPUB)?;
    let sod = read_file(file_id::SOD)?;
    let internal_authentication = internal_authenticate(transport, challenge)?;
    Ok(NisRead {
        id_servizi,
        public_key,
        sod,
        internal_authentication,
    })
}

/// The NIS in `EF.ID_Servizi`: its first 12 bytes, which must be digits.
pub fn nis(id_servizi: &[u8]) -> Result<String, EmrtdError> {
    match id_servizi.get(..NIS_LENGTH) {
        Some(digits) if digits.iter().all(u8::is_ascii_digit) => {
            Ok(String::from_utf8_lossy(digits).into_owned())
        }
        _ => Err(EmrtdError::Malformed(
            "EF.ID_Servizi does not start with 12 digits",
        )),
    }
}

/// `EF.Servizi_Int.Kpub` without the filler after the key: the bytes EF.SOD hashes.
pub fn public_key_der(file: &[u8]) -> Result<&[u8], EmrtdError> {
    match tlv::first_object(file)? {
        (key, _) if key.tag == 0x30 => Ok(key.raw),
        _ => Err(EmrtdError::Malformed(
            "EF.Servizi_Int.Kpub does not hold an RSAPublicKey",
        )),
    }
}

/// `H(KPUB)`: SHA-256 of the key in `EF.Servizi_Int.Kpub`, the value a pinless service stores
/// next to the NIS. `cie-nis-java-sdk` reports it hex encoded.
pub fn public_key_hash(file: &[u8]) -> Result<[u8; 32], EmrtdError> {
    Ok(Sha256::digest(public_key_der(file)?).into())
}

/// `MSE SET` for RSA PKCS#1 client/server authentication (`80 01 02`) with the services key
/// (`84 01 83`), then `INTERNAL AUTHENTICATE` over the challenge.
fn internal_authenticate<T: ApduTransport + ?Sized>(
    transport: &mut T,
    challenge: &[u8],
) -> Result<Vec<u8>, EmrtdError> {
    let mse = Command {
        cla: 0x00,
        ins: 0x22,
        p1: 0x41,
        p2: 0xA4,
        data: vec![0x80, 0x01, 0x02, 0x84, 0x01, 0x83],
        le: None,
    };
    expect_ok(ias::send(transport, &mse)?.1)?;
    let authenticate = Command {
        cla: 0x00,
        ins: 0x88,
        p1: 0x00,
        p2: 0x00,
        data: challenge.to_vec(),
        le: Some(0x100),
    };
    let (signature, sw) = ias::send(transport, &authenticate)?;
    expect_ok(sw)?;
    if signature.is_empty() {
        return Err(EmrtdError::Malformed(
            "INTERNAL AUTHENTICATE returned no signature",
        ));
    }
    Ok(signature)
}
