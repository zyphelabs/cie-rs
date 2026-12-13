//! The Logical Data Structure (ICAO 9303 part 10): EF.COM, DG1, DG2 and the EF.SOD envelope.
//!
//! Parsing here serves the terminal — which data groups exist, what the chip says the MRZ is,
//! the portrait to show. It authenticates nothing: that is Passive Authentication's job, over the
//! raw file bytes.

use crate::error::EmrtdError;
use crate::tlv;

/// EF.COM: LDS version and the data groups present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Com {
    /// `aabb`, e.g. `0107` for LDS 1.7.
    pub lds_version: String,
    /// `aabbcc`, e.g. `040000` for Unicode 4.0.0.
    pub unicode_version: String,
    /// Data group numbers, 1–16.
    pub data_groups: Vec<u8>,
}

impl Com {
    pub fn parse(file: &[u8]) -> Result<Self, EmrtdError> {
        let com = tlv::expect_object(file, 0x60)?;
        let text = |tag| -> Result<String, EmrtdError> {
            String::from_utf8(com.child(tag)?.value.to_vec())
                .map_err(|_| EmrtdError::Malformed("EF.COM version is not text"))
        };
        Ok(Self {
            lds_version: text(0x5F01)?,
            unicode_version: text(0x5F36)?,
            data_groups: com
                .child(0x5C)?
                .value
                .iter()
                .filter_map(|tag| data_group_number(*tag))
                .collect(),
        })
    }

    pub fn has(&self, data_group: u8) -> bool {
        self.data_groups.contains(&data_group)
    }
}

/// The data group a file's outer tag stands for (part 10 §4.6).
pub fn data_group_number(tag: u8) -> Option<u8> {
    const TAGS: [u8; 16] = [
        0x61, 0x75, 0x63, 0x76, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
        0x70,
    ];
    TAGS.iter()
        .position(|t| *t == tag)
        .map(|index| index as u8 + 1)
}

/// The file identifier of a data group: `0101` for DG1 through `0110` for DG16.
pub fn data_group_file_id(data_group: u8) -> Option<u16> {
    (1..=16)
        .contains(&data_group)
        .then_some(0x0100 | data_group as u16)
}

/// DG1: the machine readable zone as the chip stores it, one unbroken string of 90 (TD1),
/// 72 (TD2) or 88 (TD3) characters.
pub fn parse_dg1(file: &[u8]) -> Result<String, EmrtdError> {
    let mrz = tlv::expect_object(file, 0x61)?.child(0x5F1F)?.value;
    if !matches!(mrz.len(), 72 | 88 | 90) || !mrz.is_ascii() {
        return Err(EmrtdError::Malformed(
            "DG1 does not hold a TD1, TD2 or TD3 zone",
        ));
    }
    String::from_utf8(mrz.to_vec()).map_err(|_| EmrtdError::Malformed("DG1 is not text"))
}

/// Splits a DG1 zone into its printed lines, the shape `cie_mrz::validate_mrz` takes.
pub fn mrz_lines(mrz: &str) -> Vec<String> {
    let line = if mrz.len() == 90 { 30 } else { mrz.len() / 2 };
    mrz.as_bytes()
        .chunks(line.max(1))
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Jpeg,
    Jpeg2000,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaceImage {
    pub format: ImageFormat,
    pub width: u16,
    pub height: u16,
    pub data: Vec<u8>,
}

/// DG2: the portraits, unwrapped from CBEFF and the ISO/IEC 19794-5 facial record.
pub fn parse_dg2(file: &[u8]) -> Result<Vec<FaceImage>, EmrtdError> {
    let group = tlv::expect_object(file, 0x75)?.child(0x7F61)?;
    let mut images = Vec::new();
    for template in group.children()?.iter().filter(|o| o.tag == 0x7F60) {
        let block = template
            .children()?
            .into_iter()
            .find(|o| matches!(o.tag, 0x5F2E | 0x7F2E))
            .ok_or(EmrtdError::Malformed(
                "biometric template without a data block",
            ))?;
        images.extend(parse_facial_record(block.value)?);
    }
    Ok(images)
}

/// ISO/IEC 19794-5:2005 §5: a 14-byte record header, then per face a 20-byte information block,
/// 8-byte feature points and a 12-byte image information block in front of the image itself.
fn parse_facial_record(record: &[u8]) -> Result<Vec<FaceImage>, EmrtdError> {
    const TRUNCATED: EmrtdError = EmrtdError::Malformed("facial record is truncated");
    let header = record.get(..14).ok_or(TRUNCATED)?;
    if &header[..4] != b"FAC\0" {
        return Err(EmrtdError::Malformed(
            "facial record without the FAC identifier",
        ));
    }
    let faces = u16::from_be_bytes([header[12], header[13]]);
    let mut rest = &record[14..];
    let mut images = Vec::new();
    for _ in 0..faces {
        let info = rest.get(..20).ok_or(TRUNCATED)?;
        let block_len = u32::from_be_bytes([info[0], info[1], info[2], info[3]]) as usize;
        let feature_points = u16::from_be_bytes([info[4], info[5]]) as usize;
        let block = rest.get(..block_len).ok_or(TRUNCATED)?;
        let image_info_at = 20 + 8 * feature_points;
        let image_info = block
            .get(image_info_at..image_info_at + 12)
            .ok_or(TRUNCATED)?;
        images.push(FaceImage {
            format: match image_info[1] {
                0 => ImageFormat::Jpeg,
                1 => ImageFormat::Jpeg2000,
                _ => return Err(EmrtdError::Unsupported("facial image data type")),
            },
            width: u16::from_be_bytes([image_info[2], image_info[3]]),
            height: u16::from_be_bytes([image_info[4], image_info[5]]),
            data: block[image_info_at + 12..].to_vec(),
        });
        rest = &rest[block_len..];
    }
    Ok(images)
}

/// EF.SOD without its `77` wrapper: the DER `ContentInfo` holding the CMS `SignedData`.
pub fn sod_signed_data(file: &[u8]) -> Result<&[u8], EmrtdError> {
    Ok(tlv::expect_object(file, 0x77)?.value)
}
