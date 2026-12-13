use crate::{ApduTransport, EmrtdError};

/// APDU transport for a connected PC/SC card. Keep exclusive access during a read.
pub struct PcscTransport<'a> {
    card: &'a pcsc::Card,
    response: Vec<u8>,
}

impl<'a> PcscTransport<'a> {
    /// Borrow an existing connection. Reader selection and disconnection stay with the caller.
    pub fn new(card: &'a pcsc::Card) -> Self {
        Self {
            card,
            response: vec![0; pcsc::MAX_BUFFER_SIZE_EXTENDED],
        }
    }
}

impl ApduTransport for PcscTransport<'_> {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        self.card
            .transmit(command, &mut self.response)
            .map(<[u8]>::to_vec)
            .map_err(|error| EmrtdError::Transport(error.to_string()))
    }
}
