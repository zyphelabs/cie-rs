//! A software IAS application holding the NIS files of `fixtures/nis`: the card's half of
//! `cie_emrtd::nis::read`, in the two ways real IAS cards are known to behave.

use std::collections::HashMap;

use cie_emrtd::nis::{CIE_AID, IAS_AID, file_id};
use cie_emrtd::{ApduTransport, EmrtdError};

fn challenge() -> Vec<u8> {
    hex::decode(include_bytes!("../fixtures/nis/challenge.hex")).expect("hex")
}

/// How the software chip ends a file and hands back the signature: the two ways real IAS cards
/// are known to behave.
#[derive(Clone, Copy)]
pub enum Dialect {
    /// Short reads end with `6282`; the signature comes straight back.
    Direct,
    /// Short reads are refused with `6Cxx`; the signature waits behind `61xx`.
    Chained,
}

pub struct IasChip {
    pub dialect: Dialect,
    /// Whether SELECT finds the IAS application; the CIE on the bench did not.
    pub has_ias: bool,
    /// False for a card that is not a CIE, a passport say.
    pub has_cie: bool,
    pub files: HashMap<u16, Vec<u8>>,
    pub signature: Vec<u8>,
    selected_ias: bool,
    selected_cie: bool,
    file: Option<u16>,
    key_set: bool,
    pending: Vec<u8>,
    pub max_le: usize,
    pub log: Vec<Vec<u8>>,
}

impl IasChip {
    pub fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            has_ias: true,
            has_cie: true,
            files: HashMap::from([
                (
                    file_id::ID_SERVIZI,
                    include_bytes!("../fixtures/nis/id_servizi.bin").to_vec(),
                ),
                (
                    file_id::SERVIZI_INT_KPUB,
                    include_bytes!("../fixtures/nis/kpub.bin").to_vec(),
                ),
                (
                    file_id::SOD,
                    include_bytes!("../fixtures/nis/sod.bin").to_vec(),
                ),
            ]),
            signature: include_bytes!("../fixtures/nis/signature.bin").to_vec(),
            selected_ias: false,
            selected_cie: false,
            file: None,
            key_set: false,
            pending: Vec::new(),
            max_le: 0,
            log: Vec::new(),
        }
    }

    fn answer(&mut self, apdu: &[u8]) -> Vec<u8> {
        let ok = |mut data: Vec<u8>| {
            data.extend([0x90, 0x00]);
            data
        };
        let status = |sw: u16| sw.to_be_bytes().to_vec();
        let (header, body) = apdu.split_at(4);
        let le = |body: &[u8]| match body.last() {
            Some(0) => 256,
            Some(&le) => le as usize,
            None => 0,
        };
        match header {
            [0x00, 0xA4, 0x04, 0x0C] => {
                let aid = &body[1..];
                if aid == IAS_AID && self.has_ias {
                    self.selected_ias = true;
                    ok(Vec::new())
                } else if aid == CIE_AID && self.has_cie && (self.selected_ias || !self.has_ias) {
                    self.selected_cie = true;
                    ok(Vec::new())
                } else {
                    status(0x6A82)
                }
            }
            [0x00, 0xA4, 0x02, 0x0C] if self.selected_cie => {
                let id = u16::from_be_bytes([body[1], body[2]]);
                if self.files.contains_key(&id) {
                    self.file = Some(id);
                    ok(Vec::new())
                } else {
                    status(0x6A82)
                }
            }
            [0x00, 0xB0, p1, p2] => {
                let Some(file) = self.file.and_then(|id| self.files.get(&id)) else {
                    return status(0x6986);
                };
                let offset = u16::from_be_bytes([*p1, *p2]) as usize;
                let le = le(body);
                self.max_le = self.max_le.max(le);
                let remaining = file.len().saturating_sub(offset);
                if remaining == 0 {
                    return status(0x6B00);
                }
                if remaining >= le {
                    return ok(file[offset..offset + le].to_vec());
                }
                match self.dialect {
                    Dialect::Direct => {
                        let mut data = file[offset..].to_vec();
                        data.extend([0x62, 0x82]);
                        data
                    }
                    Dialect::Chained => status(0x6C00 | remaining as u16),
                }
            }
            [0x00, 0x22, 0x41, 0xA4] => {
                self.key_set = body == [0x06, 0x80, 0x01, 0x02, 0x84, 0x01, 0x83];
                if self.key_set {
                    ok(Vec::new())
                } else {
                    status(0x6A80)
                }
            }
            [0x00, 0x88, 0x00, 0x00] if self.key_set => {
                let data = &body[1..=body[0] as usize];
                if data != challenge() {
                    // The fixture only holds a signature over the fixture challenge.
                    return status(0x6A80);
                }
                match self.dialect {
                    Dialect::Direct => ok(self.signature.clone()),
                    Dialect::Chained => {
                        self.pending = self.signature.clone();
                        status(0x6100)
                    }
                }
            }
            [0x00, 0xC0, 0x00, 0x00] => {
                let take = le(body).min(self.pending.len());
                let chunk: Vec<u8> = self.pending.drain(..take).collect();
                match self.pending.len() {
                    0 => ok(chunk),
                    left => {
                        let mut data = chunk;
                        data.extend(status(0x6100 | left.min(0xFF) as u16));
                        data
                    }
                }
            }
            _ => status(0x6D00),
        }
    }
}

impl ApduTransport for IasChip {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        self.log.push(command.to_vec());
        Ok(self.answer(command))
    }
}
