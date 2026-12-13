//! Active Authentication (ICAO 9303 part 11 §6.1), terminal side: the chip signs a challenge with
//! the private key behind DG15.
//!
//! This module only collects the signature. Whoever issued the challenge verifies it against DG15
//! — and DG15 against the Document Security Object — so the proof survives an untrusted terminal.

use crate::error::EmrtdError;
use crate::sm::{Command, SecureMessaging};
use crate::transport::{ApduTransport, expect_ok};

/// `INTERNAL AUTHENTICATE` over `challenge` (RND.IFD, 8 bytes). Returns the raw signature: an
/// ISO/IEC 9796-2 scheme 1 block for RSA, plain `r ‖ s` for ECDSA.
///
/// A 2048-bit RSA signature does not fit a protected short response: with
/// [`SecureMessaging::set_extended_length`] the request goes out in extended form, without it in
/// short form, which covers RSA-1024 and every ECDSA key.
pub fn internal_authenticate<T: ApduTransport + ?Sized>(
    transport: &mut T,
    sm: &mut SecureMessaging,
    challenge: &[u8; 8],
) -> Result<Vec<u8>, EmrtdError> {
    let (signature, sw) = sm.send(
        transport,
        &Command {
            cla: 0x00,
            ins: 0x88,
            p1: 0x00,
            p2: 0x00,
            data: challenge.to_vec(),
            le: Some(if sm.extended_length() { 0 } else { 0x100 }),
        },
    )?;
    expect_ok(sw)?;
    if signature.is_empty() {
        return Err(EmrtdError::Malformed(
            "INTERNAL AUTHENTICATE returned no signature",
        ));
    }
    Ok(signature)
}
