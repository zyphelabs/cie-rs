//! A CIE in one tap: the ICAO application behind the CAN, then the NIS of the IAS application,
//! over the same connection.
//!
//! The order is not free. The document goes first: its files sit behind PACE, and the first
//! command of the NIS read is a `SELECT` in the clear, which ends the secure messaging session
//! whether the card accepts it or refuses it, and whose status [`crate::nis`] ignores anyway.
//! The other way round would leave the card inside the CIE application, where `EF.CardAccess`
//! is not found and PACE never starts.
//!
//! The two reads stay two: each has its own challenge, its own encoding and its own verifier
//! (`verify::verify_document`, `verify::verify_nis`). Nothing signed ties the NIS to the
//! document: the ICAO EF.SOD does not cover it, so that both came from one card is the
//! reader's word.

use crate::access_key::AccessKey;
use crate::document::{self, DocumentRead, ReadOptions};
use crate::error::EmrtdError;
use crate::nis::{self, CHALLENGE_LENGTHS, NisRead};
use crate::transport::{ApduTransport, Entropy};

#[derive(Debug, PartialEq, Eq)]
pub struct CieRead {
    pub document: DocumentRead,
    /// The NIS, or why it could not be read. The document comes back either way: it is the
    /// long read, and a card without the IAS application (any other eMRTD) still has it.
    pub nis: Result<NisRead, EmrtdError>,
}

/// [`document::read`] and then [`nis::read`] over `nis_challenge`, which must be 8 to 64 bytes.
/// A failure of the document read is the error of the call; one of the NIS read is in the
/// result.
pub fn read<T, E>(
    transport: &mut T,
    entropy: &mut E,
    key: &AccessKey,
    options: &ReadOptions,
    nis_challenge: &[u8],
) -> Result<CieRead, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    // Before the tap, not after the seconds the document takes.
    if !CHALLENGE_LENGTHS.contains(&nis_challenge.len()) {
        return Err(EmrtdError::Unsupported(
            "Internal Authentication challenge outside 8 to 64 bytes",
        ));
    }
    let document = document::read(transport, entropy, key, options)?;
    // A short `READ BINARY` asks for at most 256 bytes; the radio also carries the status word.
    let max_read = (options.max_response_length.clamp(3, 0x102) - 2) as u16;
    let nis = nis::read(transport, nis_challenge, max_read);
    Ok(CieRead { document, nis })
}
