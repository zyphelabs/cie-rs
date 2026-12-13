//! A CIE in one tap: the document behind the CAN and then the NIS, through a software card that
//! has both applications, the eMRTD of `support` and the IAS of `support::ias_chip`.

mod support;

use cie_emrtd::access_key::AccessKey;
use cie_emrtd::document::{AccessProtocol, ReadOptions};
use cie_emrtd::nis::{self, CIE_AID, IAS_AID};
use cie_emrtd::reader::file_id;
use cie_emrtd::{ApduTransport, Curve, EmrtdError, cie, tlv};
use support::ias_chip::{Dialect, IasChip};
use support::{SeededEntropy, SimulatedChip};

fn nis_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/nis/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn nis_challenge() -> Vec<u8> {
    hex::decode(nis_fixture("challenge.hex")).expect("hex")
}

fn can() -> AccessKey {
    AccessKey::Can("123456".to_owned())
}

/// What a card does with a command in the clear while a secure messaging session is open.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Interruption {
    /// Drops the session and refuses the command with `6988`: ICAO 9303 part 11 §9.8.
    Refused,
    /// Drops the session and runs the command.
    Accepted,
}

/// Both applications on one chip. Commands reach the eMRTD until the IAS or CIE application
/// is selected by name, and the IAS from then on.
struct Card {
    emrtd: SimulatedChip,
    ias: IasChip,
    interruption: Interruption,
    in_ias: bool,
}

impl Card {
    fn new(interruption: Interruption, dialect: Dialect) -> Self {
        let mut emrtd = SimulatedChip::new(Curve::BrainpoolP256r1, can());
        // PACE with AES-128 on brainpoolP256r1 (parameter 13), as the CIE advertises.
        let mut info = tlv::encode(
            0x06,
            &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02],
        );
        info.extend(tlv::encode(0x02, &[2]));
        info.extend(tlv::encode(0x02, &[13]));
        emrtd.files.insert(
            file_id::EF_CARD_ACCESS,
            tlv::encode(0x31, &tlv::encode(0x30, &info)),
        );
        let mut com = hex::decode("5F0104303130375F3606303430303030").expect("hex");
        com.extend(tlv::encode(0x5C, &[0x61, 0x75]));
        emrtd.files.insert(file_id::EF_COM, tlv::encode(0x60, &com));
        emrtd
            .files
            .insert(file_id::EF_SOD, tlv::encode(0x77, &[0x30; 1_500]));
        emrtd
            .files
            .insert(file_id::EF_DG1, tlv::encode(0x61, &[0x5A; 93]));
        emrtd
            .files
            .insert(file_id::EF_DG2, tlv::encode(0x75, &[0xA5; 5_000]));

        let mut ias = IasChip::new(dialect);
        // A card that refused the SELECT of the IAS application never selected it.
        ias.has_ias = interruption == Interruption::Accepted;
        Self {
            emrtd,
            ias,
            interruption,
            in_ias: false,
        }
    }
}

impl ApduTransport for Card {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        if self.in_ias {
            return self.ias.transceive(command);
        }
        let selects_ias = command.len() > 5
            && command[..4] == [0x00, 0xA4, 0x04, 0x0C]
            && (command[5..] == IAS_AID || command[5..] == CIE_AID);
        if !selects_ias {
            return self.emrtd.transceive(command);
        }
        // In the clear, inside the eMRTD's session: the session is gone either way.
        let refusal = self.emrtd.transceive(command)?;
        self.in_ias = true;
        match self.interruption {
            Interruption::Refused => Ok(refusal),
            Interruption::Accepted => self.ias.transceive(command),
        }
    }
}

fn read(card: &mut Card, max_response: usize) -> Result<cie::CieRead, EmrtdError> {
    let options = ReadOptions {
        max_response_length: max_response,
        ..ReadOptions::default()
    };
    cie::read(
        card,
        &mut SeededEntropy::new(5),
        &can(),
        &options,
        &nis_challenge(),
    )
}

#[test]
fn the_document_and_the_nis_are_read_in_one_tap() {
    for interruption in [Interruption::Refused, Interruption::Accepted] {
        for dialect in [Dialect::Direct, Dialect::Chained] {
            for max_response in [261, 0x100, 90] {
                let mut card = Card::new(interruption, dialect);
                let read = read(&mut card, max_response)
                    .unwrap_or_else(|error| panic!("{interruption:?}: {error}"));

                assert_eq!(read.document.access_protocol, AccessProtocol::PaceCan);
                assert_eq!(read.document.sod, card.emrtd.files[&file_id::EF_SOD]);
                let groups: Vec<u8> = read
                    .document
                    .data_groups
                    .iter()
                    .map(|(number, _)| *number)
                    .collect();
                assert_eq!(groups, [1, 2]);
                assert!(read.document.data_groups[1].1 == card.emrtd.files[&file_id::EF_DG2]);

                let nis = read.nis.expect("the NIS is read");
                assert_eq!(nis.id_servizi, nis_fixture("id_servizi.bin"));
                assert_eq!(nis.public_key, nis_fixture("kpub.bin"));
                assert_eq!(nis.sod, nis_fixture("sod.bin"));
                assert_eq!(nis.internal_authentication, nis_fixture("signature.bin"));
                assert!(card.ias.max_le <= max_response.min(0x102) - 2);
            }
        }
    }
}

#[test]
fn the_nis_read_starts_in_the_clear_and_the_document_is_not_touched_again() {
    let mut card = Card::new(Interruption::Refused, Dialect::Direct);
    read(&mut card, 261).expect("reads").nis.expect("the NIS");
    assert!(card.in_ias);
    // The SELECT of the IAS application was spent on ending the eMRTD's session; the IAS
    // heard the one of the CIE application first, and nothing protected.
    let first = &card.ias.log[0];
    assert_eq!(first[..4], [0x00, 0xA4, 0x04, 0x0C]);
    assert_eq!(first[5..], CIE_AID);
    assert!(card.ias.log.iter().all(|apdu| apdu[0] & 0x0C == 0));
}

#[test]
fn a_document_without_the_ias_application_still_comes_back() {
    // A passport, or a CIE that will not give its NIS: the document was read, the NIS was not.
    let mut card = Card::new(Interruption::Refused, Dialect::Direct);
    card.ias.has_cie = false;
    let read = read(&mut card, 261).expect("the document is read");
    assert_eq!(read.document.data_groups.len(), 2);
    assert_eq!(read.nis, Err(EmrtdError::StatusWord(0x6A82)));
}

#[test]
fn a_failed_document_read_is_the_error_and_the_nis_is_not_tried() {
    let mut card = Card::new(Interruption::Refused, Dialect::Direct);
    let outcome = cie::read(
        &mut card,
        &mut SeededEntropy::new(5),
        &AccessKey::Can("654321".to_owned()),
        &ReadOptions::default(),
        &nis_challenge(),
    );
    assert_eq!(outcome, Err(EmrtdError::StatusWord(0x6300)));
    assert!(!card.in_ias && card.ias.log.is_empty());
}

#[test]
fn the_nis_challenge_is_checked_before_the_card_is_asked_anything() {
    for length in [0, 7, 65] {
        let mut card = Card::new(Interruption::Refused, Dialect::Direct);
        let outcome = cie::read(
            &mut card,
            &mut SeededEntropy::new(5),
            &can(),
            &ReadOptions::default(),
            &vec![0; length],
        );
        assert!(matches!(outcome, Err(EmrtdError::Unsupported(_))));
        assert_eq!(card.emrtd.exchanges, 0);
    }
}

#[test]
fn the_other_order_does_not_work() {
    // Why `cie::read` reads the document first. A card that stays inside the CIE application
    // after the NIS, as this one does, has no EF.CardAccess to find there, and a CAN has no
    // BAC to fall back on.
    let mut card = Card::new(Interruption::Accepted, Dialect::Direct);
    nis::read(&mut card, &nis_challenge(), 256).expect("the NIS alone is read");
    assert_eq!(
        cie_emrtd::document::read(
            &mut card,
            &mut SeededEntropy::new(5),
            &can(),
            &ReadOptions::default()
        ),
        Err(EmrtdError::Unsupported(
            "the chip has no readable EF.CardAccess, so no PACE for a CAN"
        ))
    );
}

#[cfg(feature = "verify")]
mod verify {
    use super::{Card, Dialect, Interruption, nis_challenge, nis_fixture, read};
    use cie_emrtd::nis::NisRead;
    use cie_emrtd::verify::{TrustStore, verify_nis};

    #[test]
    fn the_nis_of_a_combined_read_verifies_like_any_other() {
        let mut card = Card::new(Interruption::Refused, Dialect::Chained);
        let sent = read(&mut card, 261)
            .expect("reads")
            .nis
            .expect("the NIS")
            .encode();
        let mut trust = TrustStore::new();
        trust.add(nis_fixture("csca.der")).expect("anchor");
        let received = NisRead::decode(&sent).expect("decodes");
        let verification = verify_nis(&received, &nis_challenge(), &trust).expect("has a NIS");
        assert!(verification.is_authentic());
        assert_eq!(verification.nis, "123456789012");
    }
}
