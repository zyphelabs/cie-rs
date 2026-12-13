//! Exercise the public facade against the same software chips as the protocol tests.
#[path = "../crates/emrtd/tests/support/mod.rs"]
mod support;

use cie::{Cie, Document, EmrtdError, Error};
use cie_emrtd::{DhGroup, KeyAgreement, access_key::AccessKey, reader::file_id, tlv};
use support::{
    SimulatedChip,
    ias_chip::{Dialect, IasChip},
};

const CAN: &str = "012345";

fn card() -> SimulatedChip {
    let group = DhGroup::from_parameter_id(2).unwrap();
    let mut chip =
        SimulatedChip::with_agreement(KeyAgreement::Dh(group), AccessKey::Can(CAN.into()));
    chip.extended_length = true;
    // PACE-DH-GM-3DES, version 2, group 2.
    chip.files.insert(
        file_id::EF_CARD_ACCESS,
        hex::decode("31143012060A04007F00070202040101020102020102").unwrap(),
    );
    chip.files.insert(
        file_id::EF_COM,
        hex::decode("60145F0104303130365F36063034303030305C026175").unwrap(),
    );
    chip.files
        .insert(file_id::EF_SOD, tlv::encode(0x77, &[0; 320]));
    // Italian issuer, ICAO specimen number and dates, multiple names.
    let zone = concat!(
        "C<ITAL898902C<3<<<<<<<<<<<<<<<",
        "6908061F9406236UTO<<<<<<<<<<<2",
        "DE<ROSSI<<ANNA<MARIA<<<<<<<<<<"
    );
    chip.files.insert(
        file_id::EF_DG1,
        tlv::encode(0x61, &[&[0x5F, 0x1F, 90][..], zone.as_bytes()].concat()),
    );
    // A single ISO 19794-5 record with a four-byte JPEG placeholder.
    let mut record = b"FAC\x00010\0".to_vec();
    record.extend(50u32.to_be_bytes());
    record.extend(1u16.to_be_bytes());
    record.extend(36u32.to_be_bytes());
    record.extend([0; 16]);
    record.extend([1, 0, 0, 80, 0, 100, 0, 0, 0, 0, 0, 0]);
    record.extend([0xff, 0xd8, 0xff, 0xd9]);
    let mut dg2 = vec![0x7F, 0x61, 56, 0x7F, 0x60, 53, 0x5F, 0x2E, 50];
    dg2.extend(record);
    chip.files.insert(file_id::EF_DG2, tlv::encode(0x75, &dg2));
    chip
}

#[test]
fn rejects_bad_inputs_before_sending_an_apdu() {
    let mut chip = card();
    let mut reader = Cie::new(&mut chip);
    for invalid in ["", "12345", "1234567", "12345 ", "٠١٢", "12AB56"] {
        assert!(matches!(
            reader.read_with_can(invalid),
            Err(Error::InvalidCan)
        ));
    }
    assert!(reader.read_with_can_and_nis(CAN, &[0; 7]).is_err());
    assert_eq!(chip.exchanges, 0);
    assert!(!format!("{:?}", AccessKey::Can(CAN.into())).contains(CAN));
}

#[test]
fn reads_dh_2048_and_preserves_signed_bytes() {
    let mut chip = card();
    let doc = Cie::new(&mut chip).read_with_can(CAN).unwrap();
    assert_eq!(doc.surname, "DE ROSSI");
    assert_eq!(doc.name, "ANNA MARIA");
    assert_eq!(doc.mrz.document_number, "L898902C");
    let portraits = doc.portraits().unwrap();
    assert_eq!(portraits.len(), 1);
    assert_eq!(portraits[0].format, cie::ImageFormat::Jpeg);
    assert_eq!(portraits[0].data, [0xff, 0xd8, 0xff, 0xd9]);
    assert_eq!(doc.raw.sod, chip.files[&file_id::EF_SOD]);
    let raw = cie::DocumentRead::decode(&doc.raw.encode()).unwrap();
    let mut invalid = raw.clone();
    invalid.data_groups[0].1[5 + 14] = b'9';
    assert!(matches!(
        Document::try_from(invalid),
        Err(Error::InvalidMrz)
    ));
    let mut foreign = raw;
    foreign.data_groups[0].1[7..10].copy_from_slice(b"UTO");
    assert!(matches!(
        Document::try_from(foreign),
        Err(Error::InvalidMrz)
    ));
    #[cfg(feature = "verify")]
    assert!(
        !cie::verify::verify_document(&doc.raw, None, &cie::verify::TrustStore::new())
            .is_authentic()
    );
}

#[test]
fn short_only_reader_reports_unsupported_dh() {
    let mut chip = card();
    assert!(matches!(
        Cie::new(&mut chip)
            .reader_limits(256, false)
            .read_with_can(CAN),
        Err(Error::Chip(EmrtdError::Unsupported(_)))
    ));
}

#[test]
fn optional_nis_failure_does_not_discard_document() {
    let mut chip = card();
    let read = Cie::new(&mut chip)
        .without_portrait()
        .read_with_can_and_nis(CAN, &[1; 16])
        .unwrap();
    assert!(read.nis.is_err());
    assert_eq!(read.document.raw.data_groups.len(), 1);
    assert!(read.document.portraits().unwrap().is_empty());
}

#[test]
fn reads_nis_with_no_can() {
    let challenge = hex::decode(include_bytes!(
        "../crates/emrtd/tests/fixtures/nis/challenge.hex"
    ))
    .unwrap();
    let mut chip = IasChip::new(Dialect::Chained);
    let read = Cie::new(&mut chip)
        .reader_limits(92, false)
        .read_nis(&challenge)
        .unwrap();
    assert_eq!(read.number, "123456789012");
    assert!(chip.max_le <= 90);
    #[cfg(feature = "verify")]
    {
        let mut trust = cie::verify::TrustStore::new();
        trust
            .add(include_bytes!("../crates/emrtd/tests/fixtures/nis/csca.der").to_vec())
            .unwrap();
        assert!(
            cie::verify::verify_nis(&read.raw, &challenge, &trust)
                .unwrap()
                .is_authentic()
        );
    }
}
