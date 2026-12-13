//! Secure messaging (ICAO 9303 part 11 §9.8), terminal side.

use zeroize::Zeroizing;

use crate::crypto::{self, Cipher};
use crate::error::EmrtdError;
use crate::tlv;
use crate::transport::{ApduTransport, exchange};

/// An unprotected command APDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
    /// Expected response length; `Some(0)` means "as much as fits".
    pub le: Option<u16>,
}

impl Command {
    /// The unprotected encoding, for the exchanges that precede access control.
    pub fn to_apdu(&self) -> Result<Vec<u8>, EmrtdError> {
        let mut apdu = vec![self.cla, self.ins, self.p1, self.p2];
        let extended = self.data.len() > 0xFF || self.le.is_some_and(|le| le > 0x100);
        if self.data.len() > 0xFFFF {
            return Err(EmrtdError::Unsupported("command data beyond 65535 bytes"));
        }
        if extended {
            apdu.push(0x00);
        }
        if !self.data.is_empty() {
            if extended {
                apdu.extend((self.data.len() as u16).to_be_bytes());
            } else {
                apdu.push(self.data.len() as u8);
            }
            apdu.extend_from_slice(&self.data);
        }
        if let Some(le) = self.le {
            if extended {
                apdu.extend(le.to_be_bytes());
            } else {
                apdu.push(le as u8);
            }
        }
        Ok(apdu)
    }
}

/// The session keys are wiped on drop.
pub struct SecureMessaging {
    cipher: Cipher,
    ks_enc: Zeroizing<Vec<u8>>,
    ks_mac: Zeroizing<Vec<u8>>,
    ssc: Vec<u8>,
    extended_length: bool,
}

impl SecureMessaging {
    pub fn new(
        cipher: Cipher,
        ks_enc: Zeroizing<Vec<u8>>,
        ks_mac: Zeroizing<Vec<u8>>,
        ssc: Vec<u8>,
    ) -> Self {
        Self {
            cipher,
            ks_enc,
            ks_mac,
            ssc,
            extended_length: false,
        }
    }

    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// Whether the chip and the reader both carry extended-length APDUs. Without it a response is
    /// capped at 256 bytes, protected objects included.
    pub fn set_extended_length(&mut self, extended_length: bool) {
        self.extended_length = extended_length;
    }

    pub fn extended_length(&self) -> bool {
        self.extended_length
    }

    /// The largest plain `Le` whose protected response still fits in `max_response` bytes:
    /// `DO'87'` (header, padding indicator, padded data), `DO'99'`, `DO'8E'` and the status word.
    pub fn max_plain_le(&self, max_response: usize) -> u16 {
        let block = self.cipher.block_size();
        let limit = if self.extended_length {
            max_response.min(0x1_0000)
        } else {
            max_response.min(0x100)
        };
        let padded = limit.saturating_sub(5 + 4 + 10 + 2) / block * block;
        padded.saturating_sub(1).clamp(1, 0xFFFF) as u16
    }

    fn increment_ssc(&mut self) {
        for byte in self.ssc.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    /// 3DES uses a zero IV; AES uses `E(KSenc, SSC)`.
    fn iv(&self) -> Result<Vec<u8>, EmrtdError> {
        let zero = vec![0u8; self.cipher.block_size()];
        if self.cipher == Cipher::TripleDes {
            return Ok(zero);
        }
        crypto::encrypt(self.cipher, &self.ks_enc, &zero, &self.ssc)
    }

    fn checksum(&self, message: &[u8]) -> Result<[u8; 8], EmrtdError> {
        let mut input = self.ssc.clone();
        input.extend_from_slice(message);
        crypto::mac(
            self.cipher,
            &self.ks_mac,
            &crypto::pad(&input, self.cipher.block_size()),
        )
    }

    pub fn protect(&mut self, command: &Command) -> Result<Vec<u8>, EmrtdError> {
        self.increment_ssc();
        let block = self.cipher.block_size();
        let header = [command.cla | 0x0C, command.ins, command.p1, command.p2];

        let mut objects = Vec::new();
        if !command.data.is_empty() {
            let encrypted = crypto::encrypt(
                self.cipher,
                &self.ks_enc,
                &self.iv()?,
                &crypto::pad(&command.data, block),
            )?;
            if command.ins & 1 == 1 {
                // Odd instruction bytes carry BER-TLV data: DO'85', no padding indicator.
                objects.extend(tlv::encode(0x85, &encrypted));
            } else {
                let mut value = vec![0x01];
                value.extend(encrypted);
                objects.extend(tlv::encode(0x87, &value));
            }
        }
        let mut extended = false;
        if let Some(le) = command.le {
            let le = match le {
                0 if self.extended_length => vec![0x00, 0x00],
                0 | 0x100 => vec![0x00],
                1..=0xFF => vec![le as u8],
                _ if self.extended_length => le.to_be_bytes().to_vec(),
                _ => {
                    return Err(EmrtdError::Unsupported(
                        "Le beyond 256 without extended length",
                    ));
                }
            };
            extended = le.len() == 2;
            objects.extend(tlv::encode(0x97, &le));
        }

        let mut message = crypto::pad(&header, block);
        message.extend_from_slice(&objects);
        objects.extend(tlv::encode(0x8E, &self.checksum(&message)?));

        let mut apdu = header.to_vec();
        if objects.len() > 0xFF || extended {
            if !self.extended_length {
                return Err(EmrtdError::Unsupported(
                    "command beyond 255 bytes without extended length",
                ));
            }
            apdu.extend([0x00, (objects.len() >> 8) as u8, objects.len() as u8]);
            apdu.extend(objects);
            apdu.extend([0x00, 0x00]);
        } else {
            apdu.push(objects.len() as u8);
            apdu.extend(objects);
            apdu.push(0x00);
        }
        Ok(apdu)
    }

    /// Verifies and decrypts a protected response body, returning the plain data and status word.
    pub fn unprotect(&mut self, response: &[u8]) -> Result<(Vec<u8>, u16), EmrtdError> {
        self.increment_ssc();
        let mut objects = Vec::new();
        let mut rest = response;
        while !rest.is_empty() {
            let (object, tail) = tlv::first_object(rest)?;
            objects.push(object);
            rest = tail;
        }
        let find = |tag: u32| {
            objects
                .iter()
                .find(|object| object.tag == tag)
                .map(|object| object.value)
        };
        let received =
            find(0x8E).ok_or(EmrtdError::Malformed("protected response without DO'8E'"))?;

        // The checksum covers the objects as the chip encoded them, whatever length form it
        // chose: re-encoding them here would only verify chips that encode as this crate does.
        let authenticated: Vec<u8> = objects
            .iter()
            .filter(|object| object.tag != 0x8E)
            .flat_map(|object| object.raw.iter().copied())
            .collect();
        if self.checksum(&authenticated)?.as_slice() != received {
            return Err(EmrtdError::SmChecksum);
        }

        let status =
            find(0x99).ok_or(EmrtdError::Malformed("protected response without DO'99'"))?;
        let [sw1, sw2] = status else {
            return Err(EmrtdError::Malformed("DO'99' is not two bytes"));
        };
        // ISO/IEC 7816-4 padding-content indicators: 01 for `80 00…` padding, 02 for none.
        // DO'85' carries no indicator and is always padded.
        let (encrypted, padded) = match (find(0x87), find(0x85)) {
            (Some([0x01, encrypted @ ..]), _) => (Some(encrypted), true),
            (Some([0x02, encrypted @ ..]), _) => (Some(encrypted), false),
            (Some(_), _) => {
                return Err(EmrtdError::Malformed(
                    "DO'87' with an unknown padding indicator",
                ));
            }
            (None, encrypted) => (encrypted, true),
        };
        let data = match encrypted {
            Some(encrypted) => {
                let plain = crypto::decrypt(self.cipher, &self.ks_enc, &self.iv()?, encrypted)?;
                if padded {
                    crypto::unpad(&plain)?.to_vec()
                } else {
                    plain
                }
            }
            None => Vec::new(),
        };
        Ok((data, u16::from_be_bytes([*sw1, *sw2])))
    }

    /// Protects `command`, sends it, and returns the verified plain response.
    pub fn send<T: ApduTransport + ?Sized>(
        &mut self,
        transport: &mut T,
        command: &Command,
    ) -> Result<(Vec<u8>, u16), EmrtdError> {
        let protected = self.protect(command)?;
        let (body, sw) = exchange(transport, &protected)?;
        if body.is_empty() {
            // The chip dropped the session: an error status word arrives unprotected.
            return Err(EmrtdError::StatusWord(sw));
        }
        self.unprotect(&body)
    }
}
