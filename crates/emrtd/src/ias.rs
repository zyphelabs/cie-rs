//! IAS file access for the Italian CIE NIS. Handle short reads, 61xx and 6Cxx responses.

use crate::error::EmrtdError;
use crate::sm::Command;
use crate::transport::{ApduTransport, exchange, expect_ok};

/// The IAS application, selected before the CIE application inside it.
pub const IAS_AID: [u8; 13] = [
    0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x09, 0x81, 0x60, 0x01,
];
pub const CIE_AID: [u8; 6] = [0xA0, 0x00, 0x00, 0x00, 0x00, 0x39];

pub mod file_id {
    /// `EF.ID_Servizi`: the NIS, 12 ASCII digits.
    pub const ID_SERVIZI: u16 = 0x1001;
    /// `EF.Servizi_Int.Kpub`: the key behind the NIS.
    pub const SERVIZI_INT_KPUB: u16 = 0x1005;
    pub const SOD: u16 = 0x1006;
}

/// The numbers the IAS EF.SOD gives its files in place of data groups, each the hash of the
/// file's content without the filler after it.
pub mod sod_number {
    pub const ID_SERVIZI: u8 = 0xA1;
    pub const SERVIZI_INT_KPUB: u8 = 0xA5;
}

pub const NIS_LENGTH: usize = 12;

pub(crate) fn select_application<T: ApduTransport + ?Sized>(
    transport: &mut T,
) -> Result<(), EmrtdError> {
    let select = |aid: &[u8]| Command {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x04,
        p2: 0x0C,
        data: aid.to_vec(),
        le: None,
    };
    // Some cards answer 6A82 to the IAS application and still select the CIE one: the
    // Ministry's Java and C++ readers send this SELECT and ignore its status word as well.
    send(transport, &select(&IAS_AID))?;
    expect_ok(send(transport, &select(&CIE_AID))?.1)
}

/// Read a transparent IAS file up to the end, including any padding.
pub(crate) fn read_file<T: ApduTransport + ?Sized>(
    transport: &mut T,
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
    expect_ok(send(transport, &select)?.1)?;

    let le = max_read.clamp(1, 0x100);
    let mut content = Vec::new();
    loop {
        let [p1, p2] = u16::try_from(content.len())
            .ok()
            .filter(|offset| *offset <= 0x7FFF)
            .ok_or(EmrtdError::Unsupported("IAS file beyond 32 KiB"))?
            .to_be_bytes();
        let read = Command {
            cla: 0x00,
            ins: 0xB0,
            p1,
            p2,
            data: Vec::new(),
            le: Some(le),
        };
        let (data, sw) = send(transport, &read)?;
        match sw {
            0x9000 if !data.is_empty() => content.extend(data),
            // Fewer bytes than asked: the end of the file.
            0x6282 => {
                content.extend(data);
                break;
            }
            // Offset past the end, or a full read that ended exactly at it.
            0x9000 | 0x6B00 => break,
            sw => return Err(EmrtdError::StatusWord(sw)),
        }
    }
    if content.is_empty() {
        return Err(EmrtdError::Malformed("empty IAS file"));
    }
    Ok(content)
}

/// Sends a command, following `61xx` with `GET RESPONSE` and
/// answering `6Cxx` by asking again with the length the chip named. The IAS application does
/// both; the ICAO one does not.
pub(crate) fn send<T: ApduTransport + ?Sized>(
    transport: &mut T,
    command: &Command,
) -> Result<(Vec<u8>, u16), EmrtdError> {
    let (data, sw) = send_once(transport, command)?;
    if sw >> 8 != 0x6C {
        return Ok((data, sw));
    }
    let retry = Command {
        le: Some(expected_length(sw)),
        ..command.clone()
    };
    send_once(transport, &retry)
}

fn send_once<T: ApduTransport + ?Sized>(
    transport: &mut T,
    command: &Command,
) -> Result<(Vec<u8>, u16), EmrtdError> {
    let (data, sw) = exchange(transport, &command.to_apdu()?)?;
    get_response(transport, data, sw)
}

/// Collects what the chip holds back behind `61xx`.
fn get_response<T: ApduTransport + ?Sized>(
    transport: &mut T,
    mut data: Vec<u8>,
    mut sw: u16,
) -> Result<(Vec<u8>, u16), EmrtdError> {
    // Bounded: a chip that keeps answering 61xx should not keep the reader here forever.
    for _ in 0..64 {
        if sw >> 8 != 0x61 {
            return Ok((data, sw));
        }
        let get_response = Command {
            cla: 0x00,
            ins: 0xC0,
            p1: 0x00,
            p2: 0x00,
            data: Vec::new(),
            le: Some(expected_length(sw)),
        };
        let (more, next) = exchange(transport, &get_response.to_apdu()?)?;
        data.extend(more);
        sw = next;
    }
    Err(EmrtdError::Malformed("endless GET RESPONSE chain"))
}

/// The length in the low byte of `61xx` and `6Cxx`, where `00` stands for 256.
fn expected_length(sw: u16) -> u16 {
    match sw & 0xFF {
        0 => 0x100,
        length => length,
    }
}
