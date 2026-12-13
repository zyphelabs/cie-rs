//! End-to-end reads against the software chip in `support`: every curve and cipher suite, short
//! and extended APDUs, files past the 32 KiB `READ BINARY` limit, Chip and Active Authentication.

mod support;

use cie_emrtd::access_key::AccessKey;
use cie_emrtd::crypto::Cipher;
use cie_emrtd::document::{self, AccessProtocol, ReadOptions};
use cie_emrtd::reader::{self, file_id};
use cie_emrtd::security_info::SecurityInfos;
use cie_emrtd::sm::SecureMessaging;
use cie_emrtd::{Curve, DhGroup, EmrtdError, KeyAgreement, active_auth, chip_auth, pace, tlv};
use support::{ChipAuthenticationKey, SeededEntropy, SimulatedChip};

const SHORT_READ: u16 = 0xDF;

fn can() -> AccessKey {
    AccessKey::Can("123456".to_owned())
}

fn parameter_id(curve: Curve) -> u8 {
    (8..=18)
        .find(|id| Curve::from_parameter_id(*id) == Ok(curve))
        .expect("every curve has a standardized id")
}

fn cipher_arc(cipher: Cipher) -> u8 {
    match cipher {
        Cipher::TripleDes => 1,
        Cipher::Aes128 => 2,
        Cipher::Aes192 => 3,
        Cipher::Aes256 => 4,
    }
}

/// `SET { PACEInfo { id-PACE-ECDH-GM-<cipher>, version 2, parameterId } }`
fn card_access(curve: Curve, cipher: Cipher) -> Vec<u8> {
    pace_card_access(0x02, cipher, parameter_id(curve))
}

/// `SET { PACEInfo { id-PACE-<mapping>-<cipher>, version 2, parameterId } }`
fn pace_card_access(mapping: u8, cipher: Cipher, parameter_id: u8) -> Vec<u8> {
    let mut info = tlv::encode(
        0x06,
        &[
            0x04,
            0x00,
            0x7F,
            0x00,
            0x07,
            0x02,
            0x02,
            0x04,
            mapping,
            cipher_arc(cipher),
        ],
    );
    info.extend(tlv::encode(0x02, &[2]));
    info.extend(tlv::encode(0x02, &[parameter_id]));
    tlv::encode(0x31, &tlv::encode(0x30, &info))
}

/// A chip running PACE with DH generic mapping on a standardized group, like the CIE.
fn dh_chip(group_id: u8, cipher: Cipher) -> SimulatedChip {
    let group = DhGroup::from_parameter_id(group_id).expect("standardized group");
    let mut chip = SimulatedChip::with_agreement(KeyAgreement::Dh(group), can());
    chip.files.insert(
        file_id::EF_CARD_ACCESS,
        pace_card_access(0x01, cipher, group_id),
    );
    chip.files.insert(file_id::EF_DG1, data_group(0x61, 93));
    chip
}

/// A data group whose content is a recognisable ramp, so a misplaced chunk shows up.
fn data_group(tag: u8, len: usize) -> Vec<u8> {
    let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    tlv::encode(tag, &body)
}

fn chip(curve: Curve, cipher: Cipher) -> SimulatedChip {
    let mut chip = SimulatedChip::new(curve, can());
    chip.files
        .insert(file_id::EF_CARD_ACCESS, card_access(curve, cipher));
    chip.files.insert(file_id::EF_DG1, data_group(0x61, 93));
    chip
}

/// The flow the SDK runs: EF.CardAccess in the clear, PACE with what it advertises, then the
/// application.
fn open(chip: &mut SimulatedChip, key: &AccessKey) -> Result<SecureMessaging, EmrtdError> {
    let card_access = reader::read_file(chip, None, file_id::EF_CARD_ACCESS, SHORT_READ)?;
    let protocol = SecurityInfos::from_card_access(&card_access)?
        .select_pace(chip.extended_length, false)
        .expect("the chip advertises a supported PACE configuration");
    let mut entropy = SeededEntropy::new(7);
    let mut sm = pace::run(chip, &mut entropy, key, &protocol, chip.extended_length)?;
    sm.set_extended_length(chip.extended_length);
    reader::select_application(chip, Some(&mut sm))?;
    Ok(sm)
}

#[test]
fn pace_runs_on_every_curve_and_cipher_suite() {
    let ciphers = [
        Cipher::TripleDes,
        Cipher::Aes128,
        Cipher::Aes192,
        Cipher::Aes256,
    ];
    for curve in Curve::ALL {
        for cipher in ciphers {
            let mut chip = chip(curve, cipher);
            let mut sm = open(&mut chip, &can())
                .unwrap_or_else(|error| panic!("{curve:?}/{cipher:?}: {error}"));
            assert_eq!(sm.cipher(), cipher);
            let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
                .unwrap_or_else(|error| panic!("{curve:?}/{cipher:?}: {error}"));
            assert_eq!(dg1, chip.files[&file_id::EF_DG1], "{curve:?}/{cipher:?}");
        }
    }
}

#[test]
fn pace_with_the_wrong_password_fails_mutual_authentication() {
    let mut chip = chip(Curve::BrainpoolP256r1, Cipher::Aes128);
    let wrong = AccessKey::Can("654321".to_owned());
    // The terminal decrypts a different nonce, maps to a different generator, and the chip
    // rejects its token.
    assert_eq!(
        open(&mut chip, &wrong).err(),
        Some(EmrtdError::StatusWord(0x6300))
    );
}

#[test]
fn files_are_not_readable_before_access_control() {
    let mut chip = chip(Curve::P256, Cipher::Aes128);
    assert_eq!(
        reader::read_file(&mut chip, None, file_id::EF_DG1, SHORT_READ),
        Err(EmrtdError::StatusWord(0x6982))
    );
}

#[test]
fn a_file_past_32k_is_read_with_the_odd_instruction() {
    // Both pass the 15-bit offset of READ BINARY (B0); 70 000 also needs the three-byte length
    // form in the file's outer tag.
    for len in [40_000usize, 70_000] {
        let mut chip = chip(Curve::BrainpoolP256r1, Cipher::Aes256);
        let dg2 = data_group(0x75, len);
        chip.files.insert(file_id::EF_DG2, dg2.clone());
        let mut sm = open(&mut chip, &can()).expect("PACE");
        let read = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG2, SHORT_READ)
            .expect("DG2 is read");
        assert_eq!(read.len(), dg2.len());
        assert!(read == dg2, "content differs for a {len}-byte file");
        assert!(chip.instructions.contains(&0xB0) && chip.instructions.contains(&0xB1));
        // B1 only once the offset no longer fits B0.
        let first_odd = chip
            .instructions
            .iter()
            .position(|ins| *ins == 0xB1)
            .expect("B1");
        assert!(
            chip.instructions[first_odd..]
                .iter()
                .all(|ins| *ins == 0xB1)
        );
    }
}

#[test]
fn extended_length_cuts_the_number_of_exchanges() {
    let dg2 = data_group(0x75, 40_000);
    let mut exchanges = Vec::new();
    for extended in [false, true] {
        let mut chip = chip(Curve::P384, Cipher::Aes128);
        chip.extended_length = extended;
        chip.files.insert(file_id::EF_DG2, dg2.clone());
        let mut sm = open(&mut chip, &can()).expect("PACE");
        let max_read = sm.max_plain_le(if extended { 0x1_0000 } else { 0x100 });
        let before = chip.exchanges;
        let read = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG2, max_read)
            .expect("DG2 is read");
        assert!(read == dg2);
        exchanges.push(chip.exchanges - before);
    }
    // Short: 40 000 / 223 ≈ 180 reads. Extended: the first 32 KiB in one, the rest in another.
    assert!(exchanges[0] > 170, "{exchanges:?}");
    assert!(exchanges[1] <= 5, "{exchanges:?}");
}

#[test]
fn max_plain_le_never_outgrows_the_response() {
    // The simulator answers 6700 when a protected response exceeds the APDU form, so a read that
    // succeeds at exactly max_plain_le proves the bound; one byte more must fail.
    for cipher in [Cipher::TripleDes, Cipher::Aes128] {
        let mut chip = chip(Curve::P256, cipher);
        chip.files.insert(file_id::EF_DG2, data_group(0x75, 2_000));
        let mut sm = open(&mut chip, &can()).expect("PACE");
        let max_read = sm.max_plain_le(0x100);
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG2, max_read)
            .expect("reads at the bound fit");
    }
    let mut chip = chip(Curve::P256, Cipher::Aes128);
    chip.files.insert(file_id::EF_DG2, data_group(0x75, 2_000));
    let mut sm = open(&mut chip, &can()).expect("PACE");
    assert_eq!(
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG2, 0x100),
        Err(EmrtdError::StatusWord(0x6700))
    );
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// DG14 with one OpenSSL-generated key and, unless `cipher` is 3DES, a matching
/// `ChipAuthenticationInfo`. Old 3DES documents ship the key alone.
fn dg14(spki: &[u8], cipher: Cipher, key_id: Option<u8>) -> Vec<u8> {
    let key_reference = key_id
        .map(|id| tlv::encode(0x02, &[id]))
        .unwrap_or_default();
    let mut public_key = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x02],
    );
    public_key.extend_from_slice(spki);
    public_key.extend(&key_reference);
    let mut set = tlv::encode(0x30, &public_key);
    if cipher != Cipher::TripleDes {
        let mut info = tlv::encode(
            0x06,
            &[
                0x04,
                0x00,
                0x7F,
                0x00,
                0x07,
                0x02,
                0x02,
                0x03,
                0x02,
                cipher_arc(cipher),
            ],
        );
        info.extend(tlv::encode(0x02, &[1]));
        info.extend(&key_reference);
        set.extend(tlv::encode(0x30, &info));
    }
    tlv::encode(0x6E, &tlv::encode(0x31, &set))
}

#[test]
fn chip_authentication_restarts_secure_messaging() {
    let cases = [
        (
            "brainpoolP256r1",
            Curve::BrainpoolP256r1,
            Cipher::TripleDes,
            None,
        ),
        (
            "brainpoolP256r1",
            Curve::BrainpoolP256r1,
            Cipher::Aes128,
            Some(1),
        ),
        ("prime256v1", Curve::P256, Cipher::Aes256, None),
        ("secp521r1", Curve::P521, Cipher::Aes192, Some(7)),
    ];
    for (name, curve, cipher, key_id) in cases {
        let spki = fixture(&format!("ca_{name}.spki.der"));
        let private = hex::decode(fixture(&format!("ca_{name}.key.hex"))).expect("hex");
        let mut chip = chip(Curve::BrainpoolP256r1, Cipher::Aes128);
        chip.files
            .insert(file_id::EF_DG14, dg14(&spki, cipher, key_id));
        chip.chip_authentication = Some(ChipAuthenticationKey {
            agreement: KeyAgreement::Ecdh(curve),
            // OpenSSL drops leading zero bytes; the simulator takes the scalar as is.
            private,
            key_id: key_id.map(|id| vec![id]),
        });

        let mut sm = open(&mut chip, &can()).expect("PACE");
        let file = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG14, SHORT_READ)
            .expect("DG14");
        let infos = SecurityInfos::from_dg14(&file).expect("DG14 parses");
        assert_eq!(
            infos.chip_authentication_keys[0].agreement,
            KeyAgreement::Ecdh(curve),
            "{name}"
        );

        let outcome =
            chip_auth::authenticate(&mut chip, &mut SeededEntropy::new(11), &mut sm, &infos)
                .expect("Chip Authentication runs")
                .expect("DG14 offers a key");
        assert_eq!(outcome.key_id, key_id.map(|id| vec![id]));
        assert_eq!(
            sm.cipher(),
            cipher,
            "{name}: the session moved to the CA suite"
        );
        // The proof: a protected read under the new keys.
        let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
            .unwrap_or_else(|error| panic!("{name}/{cipher:?}: {error}"));
        assert_eq!(dg1, chip.files[&file_id::EF_DG1]);
    }
}

#[test]
fn a_cloned_chip_fails_chip_authentication() {
    // A clone copies DG14 — it is public — but cannot copy the private key.
    let spki = fixture("ca_prime256v1.spki.der");
    let mut chip = chip(Curve::BrainpoolP256r1, Cipher::Aes128);
    chip.files
        .insert(file_id::EF_DG14, dg14(&spki, Cipher::Aes128, None));
    chip.chip_authentication = Some(ChipAuthenticationKey {
        agreement: KeyAgreement::Ecdh(Curve::P256),
        private: vec![0x42; 32],
        key_id: None,
    });

    let mut sm = open(&mut chip, &can()).expect("PACE");
    let file =
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG14, SHORT_READ).expect("DG14");
    let infos = SecurityInfos::from_dg14(&file).expect("DG14 parses");
    chip_auth::authenticate(&mut chip, &mut SeededEntropy::new(11), &mut sm, &infos)
        .expect("the exchange itself completes")
        .expect("DG14 offers a key");
    // The two sides now hold different keys: the chip rejects the terminal's checksum.
    assert_eq!(
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ),
        Err(EmrtdError::StatusWord(0x6988))
    );
}

#[test]
fn a_dg14_key_on_an_unknown_curve_is_skipped() {
    // secp256k1, named: parses as SecurityInfos, offers no usable key.
    let spki = hex::decode(concat!(
        "3056301006072a8648ce3d020106052b8104000a034200",
        "04",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    ))
    .expect("hex");
    let infos = SecurityInfos::from_dg14(&dg14(&spki, Cipher::Aes128, None)).expect("parses");
    assert!(infos.chip_authentication_keys.is_empty());
    assert_eq!(infos.chip_authentication.len(), 1);
}

#[test]
fn a_dg14_key_on_secp224r1_is_usable() {
    // The generator of secp224r1, named.
    let spki = hex::decode(concat!(
        "304e301006072a8648ce3d020106052b81040021033a0004",
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34"
    ))
    .expect("hex");
    let infos = SecurityInfos::from_dg14(&dg14(&spki, Cipher::Aes128, None)).expect("parses");
    assert_eq!(
        infos.chip_authentication_keys[0].agreement,
        KeyAgreement::Ecdh(Curve::P224)
    );
}

#[test]
fn active_authentication_returns_the_signature() {
    let challenge = [0xF1, 0x73, 0x58, 0x99, 0x74, 0xBF, 0x40, 0xC6];
    // RSA-1024 fits a short protected response; RSA-2048 needs extended length.
    for (modulus_len, extended, fits) in
        [(128, false, true), (256, false, false), (256, true, true)]
    {
        let mut chip = chip(Curve::BrainpoolP256r1, Cipher::Aes128);
        chip.extended_length = extended;
        chip.active_authentication_signature = (0..modulus_len).map(|i| i as u8).collect();
        let mut sm = open(&mut chip, &can()).expect("PACE");
        let signature = active_auth::internal_authenticate(&mut chip, &mut sm, &challenge);
        if fits {
            assert_eq!(
                signature.as_deref(),
                Ok(&chip.active_authentication_signature[..])
            );
        } else {
            assert_eq!(signature, Err(EmrtdError::StatusWord(0x6700)));
        }
    }
}

fn ef_com(tags: &[u8]) -> Vec<u8> {
    let mut body = hex::decode("5F0104303130375F3606303430303030").expect("hex");
    body.extend(tlv::encode(0x5C, tags));
    tlv::encode(0x60, &body)
}

#[test]
fn a_whole_document_is_read_in_one_call() {
    let spki = fixture("ca_brainpoolP256r1.spki.der");
    let private = hex::decode(fixture("ca_brainpoolP256r1.key.hex")).expect("hex");
    let challenge = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    for extended in [false, true] {
        let mut chip = chip(Curve::BrainpoolP384r1, Cipher::Aes256);
        chip.extended_length = extended;
        chip.files
            .insert(file_id::EF_COM, ef_com(&[0x61, 0x75, 0x6E, 0x6F]));
        chip.files.insert(file_id::EF_SOD, data_group(0x77, 2_100));
        chip.files.insert(file_id::EF_DG2, data_group(0x75, 36_000));
        chip.files
            .insert(file_id::EF_DG14, dg14(&spki, Cipher::Aes128, None));
        chip.files.insert(file_id::EF_DG15, data_group(0x6F, 300));
        chip.chip_authentication = Some(ChipAuthenticationKey {
            agreement: KeyAgreement::Ecdh(Curve::BrainpoolP256r1),
            private: private.clone(),
            key_id: None,
        });
        chip.active_authentication_signature = vec![0x5A; if extended { 256 } else { 128 }];

        let options = ReadOptions {
            max_response_length: if extended { 0xFFFF } else { 0x100 },
            extended_length: extended,
            extended_length_reads: extended,
            active_authentication_challenge: Some(challenge),
            ..ReadOptions::default()
        };
        let read = document::read(&mut chip, &mut SeededEntropy::new(3), &can(), &options)
            .unwrap_or_else(|error| panic!("extended={extended}: {error}"));

        assert_eq!(read.access_protocol, AccessProtocol::PaceCan);
        assert_eq!(
            read.card_access.as_ref(),
            chip.files.get(&file_id::EF_CARD_ACCESS)
        );
        assert_eq!(read.sod, chip.files[&file_id::EF_SOD]);
        let groups: Vec<u8> = read.data_groups.iter().map(|(number, _)| *number).collect();
        assert_eq!(groups, [14, 1, 2, 15]);
        for (number, file) in &read.data_groups {
            assert!(
                *file == chip.files[&(0x0100 | *number as u16)],
                "DG{number}"
            );
        }
        assert!(read.chip_authentication.is_some());
        assert_eq!(
            read.active_authentication,
            Some(chip.active_authentication_signature.clone())
        );
        // Active Authentication ran last, under the Chip Authentication session.
        let general_authenticate = chip.instructions.iter().rposition(|ins| *ins == 0x86);
        let internal_authenticate = chip.instructions.iter().rposition(|ins| *ins == 0x88);
        assert!(general_authenticate < internal_authenticate);
        assert_eq!(internal_authenticate, Some(chip.instructions.len() - 1));
    }
}

#[test]
fn a_can_cannot_open_a_bac_only_document() {
    let mut chip = SimulatedChip::new(Curve::P256, can());
    assert_eq!(
        document::read(
            &mut chip,
            &mut SeededEntropy::new(3),
            &can(),
            &ReadOptions::default()
        ),
        Err(EmrtdError::Unsupported(
            "the chip has no readable EF.CardAccess, so no PACE for a CAN"
        ))
    );
}

#[test]
fn pace_runs_on_every_dh_group_and_cipher_suite() {
    let ciphers = [
        Cipher::TripleDes,
        Cipher::Aes128,
        Cipher::Aes192,
        Cipher::Aes256,
    ];
    for group in 0..=2 {
        for cipher in ciphers {
            let mut chip = dh_chip(group, cipher);
            // 2048-bit groups exchange 256-byte values.
            chip.extended_length = group > 0;
            let mut sm = open(&mut chip, &can())
                .unwrap_or_else(|error| panic!("group {group}/{cipher:?}: {error}"));
            assert_eq!(sm.cipher(), cipher);
            let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
                .unwrap_or_else(|error| panic!("group {group}/{cipher:?}: {error}"));
            assert_eq!(
                dg1,
                chip.files[&file_id::EF_DG1],
                "group {group}/{cipher:?}"
            );
        }
    }
}

#[test]
fn pace_dh_with_the_wrong_can_fails_mutual_authentication() {
    let mut chip = dh_chip(2, Cipher::TripleDes);
    chip.extended_length = true;
    let wrong = AccessKey::Can("654321".to_owned());
    assert_eq!(
        open(&mut chip, &wrong).err(),
        Some(EmrtdError::StatusWord(0x6300))
    );
}

#[test]
fn pace_dh_2048_needs_extended_length() {
    let mut chip = dh_chip(2, Cipher::TripleDes);
    let read = document::read(
        &mut chip,
        &mut SeededEntropy::new(3),
        &can(),
        &ReadOptions::default(),
    );
    assert_eq!(
        read.err(),
        Some(EmrtdError::Unsupported(
            "the chip's PACE domain parameters need extended-length APDUs, which this reader cannot send"
        ))
    );
}

#[test]
fn pace_chip_authentication_mapping_runs_as_the_generic_mapping() {
    let mut chip = SimulatedChip::new(Curve::BrainpoolP256r1, can());
    chip.files.insert(
        file_id::EF_CARD_ACCESS,
        pace_card_access(0x06, Cipher::Aes128, 13),
    );
    chip.files.insert(file_id::EF_DG1, data_group(0x61, 93));
    let mut sm = open(&mut chip, &can()).expect("PACE-CAM");
    let dg1 =
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ).expect("DG1");
    assert_eq!(dg1, chip.files[&file_id::EF_DG1]);
}

#[test]
fn a_card_access_behind_another_application_is_read_after_selecting_the_master_file() {
    let mut chip = dh_chip(2, Cipher::TripleDes);
    chip.extended_length = true;
    chip.files.insert(file_id::EF_COM, ef_com(&[0x61]));
    chip.files.insert(file_id::EF_SOD, data_group(0x77, 300));
    chip.card_access_needs_master_file = true;
    let options = ReadOptions {
        max_response_length: 0xFFFF,
        extended_length: true,
        ..ReadOptions::default()
    };
    let read = document::read(&mut chip, &mut SeededEntropy::new(3), &can(), &options)
        .expect("the read goes through");
    assert_eq!(read.access_protocol, AccessProtocol::PaceCan);
}

/// DG14 with a DH key: `id-PK-DH` and, unless `cipher` is 3DES, an `id-CA-DH` info.
fn dh_dg14(spki: &[u8], cipher: Cipher) -> Vec<u8> {
    let mut public_key = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x01],
    );
    public_key.extend_from_slice(spki);
    let mut set = tlv::encode(0x30, &public_key);
    if cipher != Cipher::TripleDes {
        let mut info = tlv::encode(
            0x06,
            &[
                0x04,
                0x00,
                0x7F,
                0x00,
                0x07,
                0x02,
                0x02,
                0x03,
                0x01,
                cipher_arc(cipher),
            ],
        );
        info.extend(tlv::encode(0x02, &[1]));
        set.extend(tlv::encode(0x30, &info));
    }
    tlv::encode(0x6E, &tlv::encode(0x31, &set))
}

#[test]
fn chip_authentication_runs_over_dh() {
    let spki = fixture("ca_dh2048_256.spki.der");
    let private = hex::decode(fixture("ca_dh2048_256.key.hex")).expect("hex");
    for cipher in [Cipher::TripleDes, Cipher::Aes128] {
        let mut chip = dh_chip(2, Cipher::TripleDes);
        chip.extended_length = true;
        chip.files.insert(file_id::EF_DG14, dh_dg14(&spki, cipher));
        chip.chip_authentication = Some(ChipAuthenticationKey {
            agreement: KeyAgreement::Dh(DhGroup::from_parameter_id(2).unwrap()),
            private: private.clone(),
            key_id: None,
        });

        let mut sm = open(&mut chip, &can()).expect("PACE");
        let file = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG14, SHORT_READ)
            .expect("DG14");
        let infos = SecurityInfos::from_dg14(&file).expect("DG14 parses");
        assert!(matches!(
            infos.chip_authentication_keys[0].agreement,
            KeyAgreement::Dh(_)
        ));
        chip_auth::authenticate(&mut chip, &mut SeededEntropy::new(11), &mut sm, &infos)
            .expect("Chip Authentication runs")
            .expect("DG14 offers a key");
        assert_eq!(sm.cipher(), cipher);
        let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
            .unwrap_or_else(|error| panic!("{cipher:?}: {error}"));
        assert_eq!(dg1, chip.files[&file_id::EF_DG1]);
    }
}

#[test]
fn chip_authentication_runs_over_a_pkcs3_dh_key() {
    // DG14 keys may use PKCS #3 `dhKeyAgreement`: (p, g), no subgroup order. Here ffdhe2048, as
    // OpenSSL wrote it.
    let spki = fixture("ca_dh_pkcs3_ffdhe2048.spki.der");
    let private = hex::decode(fixture("ca_dh_pkcs3_ffdhe2048.key.hex")).expect("hex");
    let mut chip = dh_chip(2, Cipher::TripleDes);
    chip.extended_length = true;
    chip.files
        .insert(file_id::EF_DG14, dh_dg14(&spki, Cipher::Aes128));

    let mut sm = open(&mut chip, &can()).expect("PACE");
    let file =
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG14, SHORT_READ).expect("DG14");
    let infos = SecurityInfos::from_dg14(&file).expect("DG14 parses");
    let agreement = infos.chip_authentication_keys[0].agreement.clone();
    let KeyAgreement::Dh(group) = &agreement else {
        panic!("a DH key, not {agreement:?}");
    };
    assert!(!group.has_order());
    chip.chip_authentication = Some(ChipAuthenticationKey {
        agreement: agreement.clone(),
        private,
        key_id: None,
    });
    chip_auth::authenticate(&mut chip, &mut SeededEntropy::new(11), &mut sm, &infos)
        .expect("Chip Authentication runs")
        .expect("DG14 offers a key");
    let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
        .expect("DG1 under the new keys");
    assert_eq!(dg1, chip.files[&file_id::EF_DG1]);
}

#[test]
fn chip_authentication_runs_over_a_pkcs3_key_on_a_prime_that_is_not_safe() {
    // The CIE's DG14: a PKCS #3 key with privateValueLength 224 on a 2048-bit prime whose p − 1
    // has a 224-bit factor the key does not name, and an explicit id-CA-DH-3DES-CBC-CBC info.
    // Synthetic, same shape (ca_dh_pkcs3_dsa.generate.sh).
    let spki = fixture("ca_dh_pkcs3_dsa.spki.der");
    let private = hex::decode(fixture("ca_dh_pkcs3_dsa.key.hex")).expect("hex");
    let mut public_key = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x01],
    );
    public_key.extend_from_slice(&spki);
    let mut info = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x01, 0x01],
    );
    info.extend(tlv::encode(0x02, &[1]));
    let mut set = tlv::encode(0x30, &public_key);
    set.extend(tlv::encode(0x30, &info));
    let dg14 = tlv::encode(0x6E, &tlv::encode(0x31, &set));

    let mut chip = dh_chip(2, Cipher::TripleDes);
    chip.extended_length = true;
    chip.files.insert(file_id::EF_DG14, dg14);
    let mut sm = open(&mut chip, &can()).expect("PACE");
    let file =
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG14, SHORT_READ).expect("DG14");
    let infos = SecurityInfos::from_dg14(&file).expect("DG14 parses");
    let [key] = infos.chip_authentication_keys.as_slice() else {
        panic!("one usable key, not {:?}", infos.chip_authentication_keys);
    };
    let KeyAgreement::Dh(group) = &key.agreement else {
        panic!("a DH key, not {:?}", key.agreement);
    };
    assert!(!group.has_order());
    chip.chip_authentication = Some(ChipAuthenticationKey {
        agreement: key.agreement.clone(),
        private,
        key_id: None,
    });
    chip_auth::authenticate(&mut chip, &mut SeededEntropy::new(11), &mut sm, &infos)
        .expect("Chip Authentication runs")
        .expect("DG14 offers a key");
    assert_eq!(sm.cipher(), Cipher::TripleDes);
    let dg1 = reader::read_file(&mut chip, Some(&mut sm), file_id::EF_DG1, SHORT_READ)
        .expect("DG1 under the new keys");
    assert_eq!(dg1, chip.files[&file_id::EF_DG1]);
}

#[test]
fn a_cie_like_document_is_read_in_one_call() {
    // What the CIE advertises: PACE-DH-GM-3DES on the 2048-bit group, extended-length APDUs.
    let mut chip = dh_chip(2, Cipher::TripleDes);
    chip.extended_length = true;
    chip.files
        .insert(file_id::EF_COM, ef_com(&[0x61, 0x75, 0x6F]));
    chip.files.insert(file_id::EF_SOD, data_group(0x77, 2_100));
    chip.files.insert(file_id::EF_DG2, data_group(0x75, 20_000));
    chip.files.insert(file_id::EF_DG15, data_group(0x6F, 300));
    chip.active_authentication_signature = vec![0x5A; 256];
    let options = ReadOptions {
        max_response_length: 0xFFFF,
        extended_length: true,
        extended_length_reads: true,
        active_authentication_challenge: Some([1, 2, 3, 4, 5, 6, 7, 8]),
        ..ReadOptions::default()
    };
    let read = document::read(&mut chip, &mut SeededEntropy::new(3), &can(), &options)
        .expect("the CIE-like document is read");
    assert_eq!(read.access_protocol, AccessProtocol::PaceCan);
    let groups: Vec<u8> = read.data_groups.iter().map(|(number, _)| *number).collect();
    assert_eq!(groups, [1, 2, 15]);
    assert_eq!(read.active_authentication, Some(vec![0x5A; 256]));
}
