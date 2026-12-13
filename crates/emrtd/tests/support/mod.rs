//! A software eMRTD: the chip half of PACE, secure messaging, Chip Authentication and file
//! access, written against the specification rather than against the terminal code under test.
//!
//! It shares the crate's symmetric primitives and curve arithmetic — both pinned byte for byte by
//! the ICAO worked examples — but none of its protocol logic, so a mistake in APDU framing, object
//! order or key switching on the terminal side fails here instead of cancelling out.

#![allow(dead_code)]

pub mod ias_chip;

use std::collections::HashMap;

use cie_emrtd::access_key::AccessKey;
use cie_emrtd::crypto::{self, Cipher, KDF_ENC, KDF_MAC};
use cie_emrtd::pace::public_key_token;
use cie_emrtd::{ApduTransport, Curve, EmrtdError, Entropy, KeyAgreement, tlv};
use sha2::{Digest, Sha256};

const SW_OK: u16 = 0x9000;
const SW_WRONG_LENGTH: u16 = 0x6700;
const SW_SECURITY_STATUS: u16 = 0x6982;
const SW_SM_INCORRECT: u16 = 0x6988;
const SW_AUTHENTICATION_FAILED: u16 = 0x6300;
const SW_FILE_NOT_FOUND: u16 = 0x6A82;
const SW_WRONG_PARAMETERS: u16 = 0x6B00;
const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;

/// A reproducible byte stream, so a failing run can be replayed.
pub struct SeededEntropy(u64);

impl SeededEntropy {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl Entropy for SeededEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EmrtdError> {
        for chunk in buf.chunks_mut(32) {
            self.0 += 1;
            let block = Sha256::digest(self.0.to_be_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

struct Session {
    cipher: Cipher,
    ks_enc: Vec<u8>,
    ks_mac: Vec<u8>,
    ssc: Vec<u8>,
}

impl Session {
    fn new(cipher: Cipher, secret: &[u8]) -> Self {
        Self {
            cipher,
            ks_enc: crypto::kdf(cipher, secret, KDF_ENC).to_vec(),
            ks_mac: crypto::kdf(cipher, secret, KDF_MAC).to_vec(),
            ssc: vec![0; cipher.block_size()],
        }
    }

    fn increment(&mut self) {
        for byte in self.ssc.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    fn iv(&self) -> Vec<u8> {
        let zero = vec![0; self.cipher.block_size()];
        if self.cipher == Cipher::TripleDes {
            return zero;
        }
        crypto::encrypt(self.cipher, &self.ks_enc, &zero, &self.ssc).expect("IV")
    }

    fn mac(&self, message: &[u8]) -> [u8; 8] {
        let mut input = self.ssc.clone();
        input.extend_from_slice(message);
        let padded = crypto::pad(&input, self.cipher.block_size());
        crypto::mac(self.cipher, &self.ks_mac, &padded).expect("MAC")
    }
}

/// A decoded command APDU.
struct Apdu {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: Vec<u8>,
    /// `None`: no `Le`. `Some(n)`: the most the terminal accepts, already expanded from `00`.
    le: Option<usize>,
    extended: bool,
}

fn decode_apdu(raw: &[u8]) -> Option<Apdu> {
    let (header, body) = (raw.get(..4)?, raw.get(4..)?);
    let (data, le, extended) = match body {
        [] => (&[][..], None, false),
        [le] => (&[][..], Some(short_le(*le)), false),
        [0x00, hi, lo] => (&[][..], Some(long_le(*hi, *lo)), true),
        [0x00, hi, lo, rest @ ..] => {
            let lc = u16::from_be_bytes([*hi, *lo]) as usize;
            match rest.get(lc..)? {
                [] => (&rest[..lc], None, true),
                [hi, lo] => (&rest[..lc], Some(long_le(*hi, *lo)), true),
                _ => return None,
            }
        }
        [lc, rest @ ..] => {
            let lc = *lc as usize;
            match rest.get(lc..)? {
                [] => (&rest[..lc], None, false),
                [le] => (&rest[..lc], Some(short_le(*le)), false),
                _ => return None,
            }
        }
    };
    Some(Apdu {
        cla: header[0],
        ins: header[1],
        p1: header[2],
        p2: header[3],
        data: data.to_vec(),
        le,
        extended,
    })
}

fn short_le(le: u8) -> usize {
    if le == 0 { 0x100 } else { le as usize }
}

fn long_le(hi: u8, lo: u8) -> usize {
    match u16::from_be_bytes([hi, lo]) {
        0 => 0x1_0000,
        le => le as usize,
    }
}

enum PaceStep {
    Idle,
    /// `MSE:Set AT` accepted: protocol identifier and password reference.
    Selected {
        oid: Vec<u8>,
        cipher: Cipher,
    },
    NonceSent {
        oid: Vec<u8>,
        cipher: Cipher,
        nonce: Vec<u8>,
    },
    Mapped {
        oid: Vec<u8>,
        cipher: Cipher,
        generator: Vec<u8>,
    },
    Agreed {
        oid: Vec<u8>,
        session: Session,
        terminal_public: Vec<u8>,
        chip_public: Vec<u8>,
    },
}

pub struct ChipAuthenticationKey {
    pub agreement: KeyAgreement,
    pub private: Vec<u8>,
    pub key_id: Option<Vec<u8>>,
}

pub struct SimulatedChip {
    pub agreement: KeyAgreement,
    pub password: AccessKey,
    pub files: HashMap<u16, Vec<u8>>,
    /// Refuses extended-length APDUs, like the chips that do not declare them in the ATS.
    pub extended_length: bool,
    /// Starts with another application selected: EF.CardAccess is found only once the master
    /// file is.
    pub card_access_needs_master_file: bool,
    master_file_selected: bool,
    pub chip_authentication: Option<ChipAuthenticationKey>,
    /// What `INTERNAL AUTHENTICATE` answers with; the signature itself is not under test here.
    pub active_authentication_signature: Vec<u8>,
    /// Every plain (pre-secure-messaging view) instruction byte served, in order.
    pub instructions: Vec<u8>,
    /// Number of command APDUs received.
    pub exchanges: usize,
    entropy: SeededEntropy,
    pace: PaceStep,
    session: Option<Session>,
    selected: Option<u16>,
    /// CA announced through `MSE:Set AT`, waiting for `GENERAL AUTHENTICATE`.
    pending_chip_authentication: Option<Cipher>,
    /// The session a Chip Authentication command arrived under, kept for its response.
    pending_session_swap: Option<Session>,
}

impl SimulatedChip {
    pub fn new(curve: Curve, password: AccessKey) -> Self {
        Self::with_agreement(KeyAgreement::Ecdh(curve), password)
    }

    pub fn with_agreement(agreement: KeyAgreement, password: AccessKey) -> Self {
        Self {
            agreement,
            password,
            files: HashMap::new(),
            extended_length: false,
            card_access_needs_master_file: false,
            master_file_selected: false,
            chip_authentication: None,
            active_authentication_signature: Vec::new(),
            instructions: Vec::new(),
            exchanges: 0,
            entropy: SeededEntropy::new(0xC41F),
            pace: PaceStep::Idle,
            session: None,
            selected: None,
            pending_chip_authentication: None,
            pending_session_swap: None,
        }
    }

    fn handle(&mut self, raw: &[u8]) -> Vec<u8> {
        self.exchanges += 1;
        let Some(apdu) = decode_apdu(raw) else {
            return status(SW_WRONG_LENGTH);
        };
        if apdu.extended && !self.extended_length {
            return status(SW_WRONG_LENGTH);
        }
        if apdu.cla & 0x0C == 0x0C {
            return self.handle_protected(apdu);
        }
        if self.session.is_some() {
            // A plain command inside a session tears it down.
            self.session = None;
            return status(SW_SM_INCORRECT);
        }
        let limit = apdu.le.unwrap_or(0);
        let (data, sw) = self.execute(&apdu);
        if data.len() > limit {
            return status(SW_WRONG_LENGTH);
        }
        respond(data, sw)
    }

    fn handle_protected(&mut self, apdu: Apdu) -> Vec<u8> {
        let Some(mut session) = self.session.take() else {
            return status(SW_SECURITY_STATUS);
        };
        session.increment();

        let Ok(objects) = tlv::parse(&apdu.data) else {
            return status(SW_SM_INCORRECT);
        };
        let block = session.cipher.block_size();
        let mut authenticated = crypto::pad(&[apdu.cla, apdu.ins, apdu.p1, apdu.p2], block);
        for (tag, value) in objects.iter().filter(|(tag, _)| *tag != 0x8E) {
            authenticated.extend(tlv::encode(*tag, value));
        }
        if tlv::find(&objects, 0x8E) != Some(&session.mac(&authenticated)[..]) {
            return status(SW_SM_INCORRECT);
        }

        let odd = apdu.ins & 1 == 1;
        let encrypted = match (odd, tlv::find(&objects, 0x87), tlv::find(&objects, 0x85)) {
            (false, Some([0x01, encrypted @ ..]), None) => Some(encrypted),
            (true, None, Some(encrypted)) => Some(encrypted),
            (_, None, None) => None,
            _ => return status(SW_SM_INCORRECT),
        };
        let data = match encrypted {
            Some(encrypted) => {
                let plain =
                    crypto::decrypt(session.cipher, &session.ks_enc, &session.iv(), encrypted);
                match plain.as_deref().map(crypto::unpad) {
                    Ok(Ok(data)) => data.to_vec(),
                    _ => return status(SW_SM_INCORRECT),
                }
            }
            None => Vec::new(),
        };
        let le = match tlv::find(&objects, 0x97) {
            Some([le]) => Some(short_le(*le)),
            Some([hi, lo]) if apdu.extended => Some(long_le(*hi, *lo)),
            Some(_) => return status(SW_SM_INCORRECT),
            None => None,
        };

        self.session = Some(session);
        let plain = Apdu {
            cla: apdu.cla & !0x0C,
            data,
            le,
            ..apdu
        };
        let (data, sw) = self.execute(&plain);
        if data.len() > le.unwrap_or(0) {
            return status(SW_WRONG_LENGTH);
        }
        // `execute` may have replaced the session (Chip Authentication): the response still
        // travels under the keys the command arrived with.
        let mut session = match self.pending_session_swap.take() {
            Some(old) => old,
            None => self.session.take().expect("session survives execution"),
        };
        session.increment();

        let mut body = Vec::new();
        if !data.is_empty() {
            let encrypted = crypto::encrypt(
                session.cipher,
                &session.ks_enc,
                &session.iv(),
                &crypto::pad(&data, block),
            )
            .expect("response encryption");
            if odd {
                body.extend(tlv::encode(0x85, &encrypted));
            } else {
                let mut value = vec![0x01];
                value.extend(encrypted);
                body.extend(tlv::encode(0x87, &value));
            }
        }
        body.extend(tlv::encode(0x99, &sw.to_be_bytes()));
        let checksum = session.mac(&body);
        body.extend(tlv::encode(0x8E, &checksum));

        if self.session.is_none() {
            self.session = Some(session);
        }
        let limit = if plain.extended { 0x1_0000 } else { 0x100 };
        if body.len() > limit {
            return status(SW_WRONG_LENGTH);
        }
        respond(body, SW_OK)
    }

    fn execute(&mut self, apdu: &Apdu) -> (Vec<u8>, u16) {
        self.instructions.push(apdu.ins);
        match (apdu.ins, apdu.p1, apdu.p2) {
            (0xA4, 0x04, 0x0C) => (Vec::new(), SW_OK),
            (0xA4, 0x00, 0x0C) if apdu.data == [0x3F, 0x00] => {
                self.master_file_selected = true;
                (Vec::new(), SW_OK)
            }
            (0xA4, 0x02, 0x0C) => self.select_file(&apdu.data),
            (0xB0, ..) => {
                let offset = u16::from_be_bytes([apdu.p1, apdu.p2]);
                if offset > 0x7FFF {
                    // Bit 8 of P1 would mean "short file identifier", not a larger offset.
                    return (Vec::new(), SW_WRONG_PARAMETERS);
                }
                self.read(offset as usize, apdu.le.unwrap_or(0))
            }
            (0xB1, 0x00, 0x00) => self.read_odd(apdu),
            (0x22, 0xC1, 0xA4) => self.pace_select(&apdu.data),
            (0x86, 0x00, 0x00) if self.pending_chip_authentication.is_some() => {
                self.chip_authentication_general_authenticate(&apdu.data)
            }
            (0x86, 0x00, 0x00) => self.pace_general_authenticate(&apdu.data),
            (0x22, 0x41, 0xA6) => self.chip_authentication_set_kat(&apdu.data),
            (0x22, 0x41, 0xA4) => self.chip_authentication_set_at(&apdu.data),
            (0x88, 0x00, 0x00) if self.session.is_some() && apdu.data.len() == 8 => {
                (self.active_authentication_signature.clone(), SW_OK)
            }
            _ => (Vec::new(), SW_INS_NOT_SUPPORTED),
        }
    }

    fn select_file(&mut self, id: &[u8]) -> (Vec<u8>, u16) {
        let &[hi, lo] = id else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let id = u16::from_be_bytes([hi, lo]);
        if !self.files.contains_key(&id) {
            return (Vec::new(), SW_FILE_NOT_FOUND);
        }
        if id == 0x011C && self.card_access_needs_master_file && !self.master_file_selected {
            return (Vec::new(), SW_FILE_NOT_FOUND);
        }
        // Only EF.CardAccess is readable before access control.
        if id != 0x011C && self.session.is_none() {
            return (Vec::new(), SW_SECURITY_STATUS);
        }
        self.selected = Some(id);
        (Vec::new(), SW_OK)
    }

    fn read(&self, offset: usize, le: usize) -> (Vec<u8>, u16) {
        let Some(file) = self.selected.and_then(|id| self.files.get(&id)) else {
            return (Vec::new(), SW_SECURITY_STATUS);
        };
        match file.get(offset..) {
            Some(rest) if !rest.is_empty() => (rest[..rest.len().min(le)].to_vec(), SW_OK),
            _ => (Vec::new(), SW_WRONG_PARAMETERS),
        }
    }

    fn read_odd(&self, apdu: &Apdu) -> (Vec<u8>, u16) {
        let Ok(objects) = tlv::parse(&apdu.data) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let Some(offset) = tlv::find(&objects, 0x54) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let offset = offset
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
        // `Le` covers the whole DO'53': shrink the payload until the object fits.
        let le = apdu.le.unwrap_or(0);
        let mut take = le;
        loop {
            let (data, sw) = self.read(offset, take);
            if sw != SW_OK {
                return (data, sw);
            }
            let object = tlv::encode(0x53, &data);
            if object.len() <= le {
                return (object, SW_OK);
            }
            take -= object.len() - le;
        }
    }

    fn pace_select(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let objects = tlv::parse(data).unwrap_or_default();
        let (Some(oid), Some([reference])) = (tlv::find(&objects, 0x80), tlv::find(&objects, 0x83))
        else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let expected = match self.password {
            AccessKey::Mrz(_) => 0x01,
            AccessKey::Can(_) => 0x02,
        };
        let Some((&arc, prefix)) = oid.split_last() else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let cipher = cie_emrtd::pace::cipher_for_oid_arc(arc);
        // DH generic mapping, or ECDH generic or Chip Authentication mapping, as the chip's
        // domain parameters allow.
        let mappings: &[u8] = match self.agreement {
            KeyAgreement::Dh(_) => &[0x01],
            KeyAgreement::Ecdh(_) => &[0x02, 0x06],
        };
        let protocol = matches!(
            prefix,
            [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, mapping] if mappings.contains(mapping)
        );
        match cipher {
            Ok(cipher) if *reference == expected && protocol => {
                self.pace = PaceStep::Selected {
                    oid: oid.to_vec(),
                    cipher,
                };
                (Vec::new(), SW_OK)
            }
            _ => (Vec::new(), 0x6A80),
        }
    }

    fn pace_general_authenticate(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let failed = || (Vec::new(), SW_AUTHENTICATION_FAILED);
        let Ok(outer) = tlv::parse(data) else {
            return failed();
        };
        let Some(Ok(inner)) = tlv::find(&outer, 0x7C).map(tlv::parse) else {
            return failed();
        };
        let reply = |tag, value: &[u8]| (tlv::encode(0x7C, &tlv::encode(tag, value)), SW_OK);
        let agreement = self.agreement.clone();

        match std::mem::replace(&mut self.pace, PaceStep::Idle) {
            PaceStep::Selected { oid, cipher } if inner.is_empty() => {
                let mut nonce = vec![0; cipher.block_size().max(16)];
                self.entropy.fill(&mut nonce).expect("entropy");
                let zero = vec![0; cipher.block_size()];
                let key = self.password.pace_key(cipher);
                let encrypted = crypto::encrypt(cipher, &key, &zero, &nonce).expect("nonce");
                self.pace = PaceStep::NonceSent { oid, cipher, nonce };
                reply(0x80, &encrypted)
            }
            PaceStep::NonceSent { oid, cipher, nonce } => {
                let Some(terminal) = tlv::find(&inner, 0x81) else {
                    return failed();
                };
                // Like a real chip, take a DH value only in its fewest octets.
                if agreement.encode_public(terminal) != terminal {
                    return failed();
                }
                let private = agreement
                    .random_private(&mut self.entropy)
                    .expect("private key");
                let public = agreement.public(&private).expect("public");
                let Ok(generator) = agreement.map_generic(&nonce, terminal, &private) else {
                    return failed();
                };
                let generator = generator.to_vec();
                self.pace = PaceStep::Mapped {
                    oid,
                    cipher,
                    generator,
                };
                reply(0x82, &agreement.encode_public(&public))
            }
            PaceStep::Mapped {
                oid,
                cipher,
                generator,
            } => {
                let Some(terminal_public) = tlv::find(&inner, 0x83) else {
                    return failed();
                };
                if agreement.encode_public(terminal_public) != terminal_public {
                    return failed();
                }
                let private = agreement
                    .random_private(&mut self.entropy)
                    .expect("private key");
                let chip_public = agreement.public_on(&generator, &private).expect("public");
                let chip_public = agreement.encode_public(&chip_public);
                let Ok(secret) = agreement.shared_secret(terminal_public, &private) else {
                    return failed();
                };
                self.pace = PaceStep::Agreed {
                    oid,
                    session: Session::new(cipher, &secret),
                    terminal_public: terminal_public.to_vec(),
                    chip_public: chip_public.clone(),
                };
                reply(0x84, &chip_public)
            }
            PaceStep::Agreed {
                oid,
                session,
                terminal_public,
                chip_public,
            } => {
                let tag = agreement.public_key_tag();
                let token = |public: &[u8]| {
                    public_key_token(session.cipher, &session.ks_mac, &oid, tag, public)
                        .expect("token")
                };
                if tlv::find(&inner, 0x85) != Some(&token(&chip_public)[..]) {
                    return failed();
                }
                let answer = reply(0x86, &token(&terminal_public));
                self.session = Some(session);
                answer
            }
            _ => failed(),
        }
    }

    fn chip_authentication_set_kat(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let objects = tlv::parse(data).unwrap_or_default();
        let Some(public) = tlv::find(&objects, 0x91) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        self.switch_keys(Cipher::TripleDes, public, tlv::find(&objects, 0x84))
    }

    fn chip_authentication_set_at(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let objects = tlv::parse(data).unwrap_or_default();
        let Some([prefix @ .., arc]) = tlv::find(&objects, 0x80) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let key_id = self
            .chip_authentication
            .as_ref()
            .and_then(|key| key.key_id.as_deref());
        let kind = match self.chip_authentication.as_ref().map(|key| &key.agreement) {
            Some(KeyAgreement::Dh(_)) => 0x01,
            _ => 0x02,
        };
        if prefix != [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, kind]
            || tlv::find(&objects, 0x84) != key_id
        {
            return (Vec::new(), 0x6A80);
        }
        match cie_emrtd::pace::cipher_for_oid_arc(*arc) {
            Ok(cipher) if cipher != Cipher::TripleDes => {
                self.pending_chip_authentication = Some(cipher);
                (Vec::new(), SW_OK)
            }
            _ => (Vec::new(), 0x6A80),
        }
    }

    fn chip_authentication_general_authenticate(&mut self, data: &[u8]) -> (Vec<u8>, u16) {
        let cipher = self
            .pending_chip_authentication
            .take()
            .expect("guarded by the caller");
        let outer = tlv::parse(data).unwrap_or_default();
        let Some(Ok(inner)) = tlv::find(&outer, 0x7C).map(tlv::parse) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let Some(public) = tlv::find(&inner, 0x80) else {
            return (Vec::new(), SW_WRONG_LENGTH);
        };
        let key_id = self
            .chip_authentication
            .as_ref()
            .and_then(|key| key.key_id.clone());
        let (_, sw) = self.switch_keys(cipher, public, key_id.as_deref());
        (
            if sw == SW_OK {
                tlv::encode(0x7C, &[])
            } else {
                Vec::new()
            },
            sw,
        )
    }

    /// Derives the Chip Authentication session and parks the old one for the pending response.
    fn switch_keys(
        &mut self,
        cipher: Cipher,
        public: &[u8],
        key_id: Option<&[u8]>,
    ) -> (Vec<u8>, u16) {
        let Some(key) = &self.chip_authentication else {
            return (Vec::new(), SW_INS_NOT_SUPPORTED);
        };
        if key.key_id.as_deref() != key_id {
            return (Vec::new(), 0x6A88);
        }
        // A DH value only in its fewest octets.
        if key.agreement.encode_public(public) != public {
            return (Vec::new(), SW_WRONG_LENGTH);
        }
        let Ok(secret) = key.agreement.shared_secret(public, &key.private) else {
            return (Vec::new(), SW_AUTHENTICATION_FAILED);
        };
        let fresh = Session::new(cipher, &secret);
        self.pending_session_swap = self.session.replace(fresh);
        (Vec::new(), SW_OK)
    }
}

fn status(sw: u16) -> Vec<u8> {
    sw.to_be_bytes().to_vec()
}

fn respond(mut data: Vec<u8>, sw: u16) -> Vec<u8> {
    data.extend(sw.to_be_bytes());
    data
}

impl ApduTransport for SimulatedChip {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        Ok(self.handle(command))
    }
}
