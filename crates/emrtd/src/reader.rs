//! Reading elementary files of the eMRTD LDS over an established secure-messaging session.

use crate::error::EmrtdError;
use crate::sm::{Command, SecureMessaging};
use crate::tlv;
use crate::transport::{ApduTransport, exchange, expect_ok};

/// The eMRTD application identifier.
pub const EMRTD_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];

pub mod file_id {
    pub const EF_CARD_ACCESS: u16 = 0x011C;
    pub const EF_COM: u16 = 0x011E;
    pub const EF_SOD: u16 = 0x011D;
    pub const EF_DG1: u16 = 0x0101;
    pub const EF_DG2: u16 = 0x0102;
    pub const EF_DG14: u16 = 0x010E;
    pub const EF_DG15: u16 = 0x010F;
}

/// `SELECT` of the master file (`3F00`), unprotected.
pub fn select_master_file<T: ApduTransport + ?Sized>(transport: &mut T) -> Result<(), EmrtdError> {
    let (_, sw) = exchange(transport, &[0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00])?;
    expect_ok(sw)
}

/// Selects the eMRTD application: in the clear before BAC, under the PACE session after PACE.
pub fn select_application<T: ApduTransport + ?Sized>(
    transport: &mut T,
    sm: Option<&mut SecureMessaging>,
) -> Result<(), EmrtdError> {
    let select = Command {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x04,
        p2: 0x0C,
        data: EMRTD_AID.to_vec(),
        le: None,
    };
    expect_ok(send(transport, sm, &select)?.1)
}

/// Sends `command` under secure messaging when a session exists, in the clear otherwise.
pub(crate) fn send<T: ApduTransport + ?Sized>(
    transport: &mut T,
    sm: Option<&mut SecureMessaging>,
    command: &Command,
) -> Result<(Vec<u8>, u16), EmrtdError> {
    match sm {
        Some(sm) => sm.send(transport, command),
        None => exchange(transport, &command.to_apdu()?),
    }
}

/// Selects and reads a whole elementary file. `max_read` is the largest plain `Le` one exchange
/// can carry; see [`SecureMessaging::max_plain_le`]. Pass no session for the files readable
/// before access control (EF.CardAccess).
pub fn read_file<T: ApduTransport + ?Sized>(
    transport: &mut T,
    mut sm: Option<&mut SecureMessaging>,
    file_id: u16,
    max_read: u16,
) -> Result<Vec<u8>, EmrtdError> {
    let select = Command {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x02,
        p2: 0x0C,
        data: file_id.to_be_bytes().to_vec(),
        le: None,
    };
    expect_ok(send(transport, sm.as_deref_mut(), &select)?.1)?;

    // The first four bytes hold the outer tag and its length field, unless the length needs three
    // bytes of its own.
    let mut content = read_binary(transport, sm.as_deref_mut(), 0, 4, max_read)?;
    if content.get(1) == Some(&0x83) {
        content.extend(read_binary(transport, sm.as_deref_mut(), 4, 1, max_read)?);
    }
    let (length, used) = tlv::decode_len(
        content
            .get(1..)
            .ok_or(EmrtdError::Malformed("empty elementary file"))?,
    )?;
    let total = 1 + used + length;
    while content.len() < total {
        let chunk = (total - content.len()).min(max_read.max(1) as usize) as u16;
        let part = read_binary(transport, sm.as_deref_mut(), content.len(), chunk, max_read)?;
        if part.is_empty() {
            return Err(EmrtdError::Malformed("READ BINARY returned no data"));
        }
        content.extend(part);
    }
    content.truncate(total);
    Ok(content)
}

/// `READ BINARY`. Offsets up to `7FFF` fit in P1-P2; beyond that (a DG2 portrait easily passes
/// 32 KiB) the odd instruction `B1` carries the offset in `DO'54'` and answers in `DO'53'`.
fn read_binary<T: ApduTransport + ?Sized>(
    transport: &mut T,
    sm: Option<&mut SecureMessaging>,
    offset: usize,
    le: u16,
    max_read: u16,
) -> Result<Vec<u8>, EmrtdError> {
    if let Ok(offset @ 0..=0x7FFF) = u16::try_from(offset) {
        let [p1, p2] = offset.to_be_bytes();
        let command = Command {
            cla: 0x00,
            ins: 0xB0,
            p1,
            p2,
            data: Vec::new(),
            le: Some(le),
        };
        let (data, sw) = send(transport, sm, &command)?;
        expect_ok(sw)?;
        return Ok(data);
    }

    let offset = u32::try_from(offset)
        .map_err(|_| EmrtdError::Unsupported("file offset beyond 32 bits"))?
        .to_be_bytes();
    let skip = offset.iter().take_while(|byte| **byte == 0).count();
    // `Le` counts the whole `DO'53'`: make room for its header without outgrowing the transport.
    let header = if le > 0xFF {
        4
    } else if le > 0x7F {
        3
    } else {
        2
    };
    let le = le.saturating_add(header).min(max_read.max(header + 1));
    let command = Command {
        cla: 0x00,
        ins: 0xB1,
        p1: 0x00,
        p2: 0x00,
        data: tlv::encode(0x54, &offset[skip..]),
        le: Some(le),
    };
    let (response, sw) = send(transport, sm, &command)?;
    expect_ok(sw)?;
    let objects = tlv::parse(&response)?;
    tlv::find(&objects, 0x53)
        .map(<[u8]>::to_vec)
        .ok_or(EmrtdError::Malformed("READ BINARY (B1) without DO'53'"))
}
