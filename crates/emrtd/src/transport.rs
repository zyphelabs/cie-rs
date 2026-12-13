use crate::error::EmrtdError;

/// One ISO 7816-4 exchange with the chip. `response` includes the trailing status word.
pub trait ApduTransport {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError>;
}

/// Source of the nonces and ephemeral keys the protocols need.
pub trait Entropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EmrtdError>;
}

/// The operating system CSPRNG.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EmrtdError> {
        getrandom::fill(buf).map_err(|_| EmrtdError::Entropy)
    }
}

/// Sends `command` and splits the response into data and status word.
pub(crate) fn exchange<T: ApduTransport + ?Sized>(
    transport: &mut T,
    command: &[u8],
) -> Result<(Vec<u8>, u16), EmrtdError> {
    let mut response = transport.transceive(command)?;
    if response.len() < 2 {
        return Err(EmrtdError::Malformed("response shorter than a status word"));
    }
    let sw2 = response.pop().unwrap_or_default();
    let sw1 = response.pop().unwrap_or_default();
    Ok((response, u16::from_be_bytes([sw1, sw2])))
}

pub(crate) fn expect_ok(sw: u16) -> Result<(), EmrtdError> {
    if sw == 0x9000 {
        Ok(())
    } else {
        Err(EmrtdError::StatusWord(sw))
    }
}
