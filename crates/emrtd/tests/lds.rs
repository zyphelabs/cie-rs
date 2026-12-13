//! LDS and SecurityInfos parsing.

use cie_emrtd::crypto::Cipher;
use cie_emrtd::lds::{self, Com, ImageFormat};
use cie_emrtd::security_info::{PaceMapping, SecurityInfos};
use cie_emrtd::{Curve, DhGroup, EmrtdError, KeyAgreement, tlv};

#[test]
fn ef_com_from_the_icao_worked_example() {
    // ICAO 9303 part 11 appendix D.4.
    let file = hex::decode("60145F0104303130365F36063034303030305C026175").expect("hex");
    let com = Com::parse(&file).expect("EF.COM parses");
    assert_eq!(com.lds_version, "0106");
    assert_eq!(com.unicode_version, "040000");
    assert_eq!(com.data_groups, [1, 2]);
    assert!(com.has(2) && !com.has(15));
    assert_eq!(lds::data_group_file_id(15), Some(0x010F));
    assert_eq!(lds::data_group_file_id(17), None);
}

#[test]
fn dg1_yields_lines_the_mrz_parser_accepts() {
    // ICAO 9303 part 4 specimen (TD3).
    let mrz = concat!(
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
    );
    let file = tlv::encode(
        0x61,
        &[&[0x5F, 0x1F, mrz.len() as u8][..], mrz.as_bytes()].concat(),
    );
    let zone = lds::parse_dg1(&file).expect("DG1 parses");
    let lines = lds::mrz_lines(&zone);
    assert_eq!(lines.len(), 2);
    let cie_mrz::MrzValidation::Valid(parsed) = cie_mrz::validate_mrz(&lines) else {
        panic!("chip MRZ must validate");
    };
    assert_eq!(parsed.document_number, "L898902C3");

    // TD1 is three lines of thirty.
    assert_eq!(lds::mrz_lines(&"A".repeat(90)).len(), 3);
    let short = tlv::encode(0x61, &[0x5F, 0x1F, 0x02, b'P', b'<']);
    assert!(matches!(
        lds::parse_dg1(&short),
        Err(EmrtdError::Malformed(_))
    ));
}

/// One ISO/IEC 19794-5 facial record with `feature_points` points around `image`.
fn facial_record(image: &[u8], data_type: u8, feature_points: u16) -> Vec<u8> {
    let block_len = 20 + 8 * feature_points as usize + 12 + image.len();
    let mut record = b"FAC\x00010\x00".to_vec();
    record.extend((14 + block_len as u32).to_be_bytes());
    record.extend(1u16.to_be_bytes());
    record.extend((block_len as u32).to_be_bytes());
    record.extend(feature_points.to_be_bytes());
    record.extend([0u8; 14]);
    record.extend(vec![0u8; 8 * feature_points as usize]);
    record.extend([0x01, data_type]);
    record.extend(480u16.to_be_bytes());
    record.extend(640u16.to_be_bytes());
    record.extend([0u8; 6]);
    record.extend_from_slice(image);
    record
}

fn dg2(record: &[u8], data_block_tag: [u8; 2]) -> Vec<u8> {
    let header = tlv::encode(0xA1, &tlv::encode(0x87, &[0x01, 0x01]));
    let mut template = header;
    template.extend(data_block_tag);
    template.extend(tlv::encode_len(record.len()));
    template.extend_from_slice(record);
    let mut group = tlv::encode(0x02, &[1]);
    group.extend([0x7F, 0x60]);
    group.extend(tlv::encode_len(template.len()));
    group.extend(template);
    let mut body = vec![0x7F, 0x61];
    body.extend(tlv::encode_len(group.len()));
    body.extend(group);
    tlv::encode(0x75, &body)
}

#[test]
fn dg2_unwraps_the_portrait() {
    let jpeg2000: Vec<u8> = [
        &[0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50][..],
        &vec![0xAB; 20_000],
    ]
    .concat();
    for (data_type, format, tag) in [
        (1, ImageFormat::Jpeg2000, [0x5F, 0x2E]),
        (0, ImageFormat::Jpeg, [0x7F, 0x2E]),
    ] {
        let file = dg2(&facial_record(&jpeg2000, data_type, 3), tag);
        let faces = lds::parse_dg2(&file).expect("DG2 parses");
        assert_eq!(faces.len(), 1);
        assert_eq!(faces[0].format, format);
        assert_eq!((faces[0].width, faces[0].height), (480, 640));
        assert!(faces[0].data == jpeg2000);
    }
}

#[test]
fn dg2_rejects_a_truncated_record() {
    let mut record = facial_record(&[0xFF, 0xD8, 0xFF], 0, 0);
    record.truncate(30);
    assert_eq!(
        lds::parse_dg2(&dg2(&record, [0x5F, 0x2E])),
        Err(EmrtdError::Malformed("facial record is truncated"))
    );
}

#[test]
fn ef_sod_envelope_is_removed() {
    let file = hex::decode("770530030201FF").expect("hex");
    assert_eq!(
        lds::sod_signed_data(&file),
        Ok(&hex::decode("30030201FF").expect("hex")[..])
    );
    assert!(lds::sod_signed_data(&[0x60, 0x00]).is_err());
}

#[test]
fn card_access_of_a_german_passport() {
    // PACEInfo { id-PACE-ECDH-GM-AES-CBC-CMAC-128, version 2, brainpoolP256r1 }.
    let file = hex::decode("31143012060A04007F0007020204020202010202010D").expect("hex");
    let infos = SecurityInfos::from_card_access(&file).expect("parses");
    assert_eq!(infos.pace.len(), 1);
    assert_eq!(infos.pace[0].mapping, PaceMapping::EcdhGeneric);
    assert_eq!(infos.pace[0].parameter_id, Some(13));
    assert_eq!(
        suite(infos.select_pace(false, false)),
        Some((KeyAgreement::Ecdh(Curve::BrainpoolP256r1), Cipher::Aes128))
    );
}

fn suite(protocol: Option<cie_emrtd::pace::PaceProtocol>) -> Option<(KeyAgreement, Cipher)> {
    protocol.map(|protocol| (protocol.agreement, protocol.cipher))
}

#[test]
fn card_access_of_an_italian_cie() {
    // Read from a CIE 3.0: PACEInfo { id-PACE-DH-GM-3DES-CBC-CBC, version 2, parameterId 2 }, the
    // 2048-bit group with a 256-bit order of RFC 5114.
    let file = hex::decode("31143012060A04007F00070202040101020102020102").expect("hex");
    let infos = SecurityInfos::from_card_access(&file).expect("parses");
    assert_eq!(infos.pace[0].mapping, PaceMapping::DhGeneric);
    let protocol = infos.select_pace(true, false).expect("a supported suite");
    assert_eq!(
        protocol.agreement,
        KeyAgreement::Dh(DhGroup::from_parameter_id(2).unwrap())
    );
    assert_eq!(protocol.cipher, Cipher::TripleDes);
    assert_eq!(
        protocol.oid,
        [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x01, 0x01]
    );
    // One set of domain parameters: MSE:Set AT leaves it implicit.
    assert_eq!(protocol.parameter_id, None);
    // 256-byte public values: the exchange needs extended-length APDUs. Without them the suite
    // is still chosen, so that the run can say what the reader lacks.
    assert!(protocol.needs_extended_length());
    assert_eq!(infos.select_pace(false, false), Some(protocol));
}

fn pace_info(mapping: u8, cipher: u8, parameter_id: u8) -> Vec<u8> {
    let mut info = tlv::encode(
        0x06,
        &[
            0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, mapping, cipher,
        ],
    );
    info.extend(tlv::encode(0x02, &[2]));
    info.extend(tlv::encode(0x02, &[parameter_id]));
    tlv::encode(0x30, &info)
}

#[test]
fn pace_selection_prefers_the_strongest_supported_suite() {
    let set = [
        pace_info(2, 2, 13), // ECDH-GM AES-128 brainpoolP256r1
        pace_info(4, 4, 16), // ECDH-IM AES-256: integrated mapping is not implemented
        pace_info(2, 3, 17), // ECDH-GM AES-192 brainpoolP512r1
        pace_info(2, 3, 16), // ECDH-GM AES-192 brainpoolP384r1
        pace_info(1, 3, 2),  // DH-GM AES-192 on 2048 bits
        pace_info(6, 4, 13), // ECDH-CAM AES-256: the generic mapping comes first
    ]
    .concat();
    let infos = SecurityInfos::from_card_access(&tlv::encode(0x31, &set)).expect("parses");
    assert_eq!(infos.pace.len(), 6);
    let ranked: Vec<_> = infos
        .pace_protocols(false)
        .into_iter()
        .map(|protocol| (protocol.agreement, protocol.cipher, protocol.parameter_id))
        .collect();
    assert_eq!(
        ranked,
        [
            (
                KeyAgreement::Ecdh(Curve::BrainpoolP512r1),
                Cipher::Aes192,
                Some(17)
            ),
            (
                KeyAgreement::Ecdh(Curve::BrainpoolP384r1),
                Cipher::Aes192,
                Some(16)
            ),
            (
                KeyAgreement::Dh(DhGroup::from_parameter_id(2).unwrap()),
                Cipher::Aes192,
                Some(2)
            ),
            (
                KeyAgreement::Ecdh(Curve::BrainpoolP256r1),
                Cipher::Aes128,
                Some(13)
            ),
            (
                KeyAgreement::Ecdh(Curve::BrainpoolP256r1),
                Cipher::Aes256,
                Some(13)
            ),
        ]
    );

    let unsupported = tlv::encode(0x31, &pace_info(4, 4, 17));
    assert_eq!(
        SecurityInfos::from_card_access(&unsupported)
            .expect("parses")
            .select_pace(true, false),
        None
    );
}

#[test]
fn every_standardized_parameter_id_is_supported() {
    for id in [0, 1, 2] {
        let file = tlv::encode(0x31, &pace_info(1, 1, id));
        let infos = SecurityInfos::from_card_access(&file).expect("parses");
        assert!(
            matches!(
                infos.select_pace(true, false).map(|p| p.agreement),
                Some(KeyAgreement::Dh(_))
            ),
            "DH group {id}"
        );
    }
    for id in 8..=18 {
        let file = tlv::encode(0x31, &pace_info(2, 1, id));
        let infos = SecurityInfos::from_card_access(&file).expect("parses");
        assert_eq!(
            infos.select_pace(true, false).map(|p| p.agreement),
            Some(KeyAgreement::Ecdh(Curve::from_parameter_id(id).unwrap())),
            "curve {id}"
        );
    }
}

#[test]
fn without_extended_length_a_short_suite_is_preferred() {
    let set = [pace_info(1, 4, 2), pace_info(2, 2, 13)].concat();
    let infos = SecurityInfos::from_card_access(&tlv::encode(0x31, &set)).expect("parses");
    assert!(matches!(
        infos.select_pace(true, false).map(|p| p.agreement),
        Some(KeyAgreement::Dh(_))
    ));
    assert_eq!(
        infos.select_pace(false, false).map(|p| p.agreement),
        Some(KeyAgreement::Ecdh(Curve::BrainpoolP256r1))
    );
}

#[test]
fn proprietary_dh_parameters_are_read_from_pace_domain_parameter_info() {
    // PACEDomainParameterInfo { id-PACE-DH-GM, dhpublicnumber (p, g, q), parameterId 32 } and a
    // PACEInfo pointing at it.
    let group = DhGroup::from_parameter_id(1).unwrap();
    let int = |bytes: &[u8]| {
        let mut value = bytes.to_vec();
        if value[0] & 0x80 != 0 {
            value.insert(0, 0);
        }
        tlv::encode(0x02, &value)
    };
    let (p, g, q) = rfc5114_group_1();
    let mut domain = int(&p);
    domain.extend(int(&g));
    domain.extend(int(&q));
    let mut algorithm = tlv::encode(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01]);
    algorithm.extend(tlv::encode(0x30, &domain));
    let mut parameters = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x01],
    );
    parameters.extend(tlv::encode(0x30, &algorithm));
    parameters.extend(tlv::encode(0x02, &[32]));
    let set = [pace_info(1, 2, 32), tlv::encode(0x30, &parameters)].concat();

    let infos = SecurityInfos::from_card_access(&tlv::encode(0x31, &set)).expect("parses");
    assert_eq!(infos.pace_domain_parameters.len(), 1);
    let protocol = infos
        .select_pace(true, false)
        .expect("the proprietary group is usable");
    assert_eq!(protocol.agreement, KeyAgreement::Dh(group));
    // Domain parameters beyond the standardized ones: the chip is told which.
    assert_eq!(protocol.parameter_id, Some(32));
}

/// EF.CardAccess with a PACEInfo (DH-GM, AES-128) and a PACEDomainParameterInfo with `(p, g, q)`,
/// both under the parameterId whose INTEGER content is `id`.
fn card_access_with_dh_domain(p: &[u8], g: &[u8], q: &[u8], id: &[u8]) -> Vec<u8> {
    let int = |bytes: &[u8]| {
        let mut value = bytes.to_vec();
        if value[0] & 0x80 != 0 {
            value.insert(0, 0);
        }
        tlv::encode(0x02, &value)
    };
    let domain = [int(p), int(g), int(q)].concat();
    let mut algorithm = tlv::encode(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01]);
    algorithm.extend(tlv::encode(0x30, &domain));
    let mut parameters = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x01],
    );
    parameters.extend(tlv::encode(0x30, &algorithm));
    parameters.extend(tlv::encode(0x02, id));
    let mut info = tlv::encode(
        0x06,
        &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x01, 0x02],
    );
    info.extend(tlv::encode(0x02, &[2]));
    info.extend(tlv::encode(0x02, id));
    let set = [tlv::encode(0x30, &info), tlv::encode(0x30, &parameters)].concat();
    tlv::encode(0x31, &set)
}

#[test]
fn a_parameter_id_of_128_or_more_keeps_its_sign_octet() {
    // DER writes 128 as 00 80: still the id the PACEInfo and its parameters share.
    let (p, g, q) = rfc5114_group_1();
    let card_access = card_access_with_dh_domain(&p, &g, &q, &[0x00, 0x80]);
    let infos = SecurityInfos::from_card_access(&card_access).expect("parses");
    assert_eq!(infos.pace_domain_parameters[0].parameter_id, Some(128));
    let protocol = infos.select_pace(true, false).expect("the group is usable");
    assert_eq!(protocol.parameter_id, Some(128));
}

#[test]
fn explicit_dh_parameters_that_are_not_a_prime_order_group_are_skipped() {
    // g^q = 1 holds for a multiple of the true order, but q is then not prime.
    let (p, g, q) = rfc5114_group_1();
    // q · 3, by hand: the test has no big-integer type.
    let mut composite = Vec::with_capacity(q.len() + 1);
    let mut carry = 0u16;
    for byte in q.iter().rev() {
        let product = *byte as u16 * 3 + carry;
        composite.push(product as u8);
        carry = product >> 8;
    }
    composite.push(carry as u8);
    composite.reverse();
    let card_access = card_access_with_dh_domain(&p, &g, &composite, &[32]);
    let infos = SecurityInfos::from_card_access(&card_access).expect("parses");
    assert!(infos.pace_domain_parameters.is_empty());
    assert_eq!(infos.select_pace(true, false), None);
}

#[test]
fn explicit_dh_parameters_need_the_callers_trust() {
    // RFC 5114 §2.2's p and q with g² as generator: a sound prime-order group, but not a
    // standardized tuple, so EF.CardAccess alone cannot vouch for it.
    let (p, _, q) = rfc5114_group_1();
    let g_squared = hex::decode(concat!(
        "1C8120DDD27E4BACC16ECB5CEA23B6396E41DCF48E5864530DBFA14BB7F15CF37533C024F9696A36D0B2D20B7A53EC86",
        "6E66AAB744A52C01BD0EB4F82C62011BC0B320A2883CEE60E34B6257A8D1A280CCB93907EB9D31F58FB4E2032419D105",
        "E8BF5CE3A71A7F8728F2D2F23112367FE678B30DD78CCAB50CB4239CDFF98386C21B8CC70F6D940DC7FBA4018747EC7E",
        "AD05B2BB51FE2049EC93D7A2E7607BCC94092903C940E52EB1F2370F388E06526D059E2852BF0770D12F653227415357",
        "5F8DD328D9261EEEF986297EB27FAB1F6640DC600FA3B6B89EF17AA56A2D8608EE81E446C94E29C516E809D77038D67F",
        "0C812C065D35D139C9FD82DD3D8BA505",
    ))
    .expect("hex");
    let card_access = card_access_with_dh_domain(&p, &g_squared, &q, &[32]);
    let infos = SecurityInfos::from_card_access(&card_access).expect("parses");
    assert_eq!(infos.pace_domain_parameters.len(), 1);
    assert_eq!(infos.select_pace(true, false), None);
    let protocol = infos
        .select_pace(true, true)
        .expect("trusted, the group is usable");
    assert!(matches!(
        &protocol.agreement,
        KeyAgreement::Dh(group) if !group.is_standardized()
    ));
}

/// RFC 5114 §2.2, as integers.
fn rfc5114_group_1() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let h = |s: &str| hex::decode(s).expect("hex");
    (
        h(concat!(
            "AD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15",
            "EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207",
            "C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A317091883681286130BC8985DB1602E714415D9330",
            "278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8",
            "BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71",
            "CF9DE5384E71B81C0AC4DFFE0C10E64F"
        )),
        h(concat!(
            "AC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFA",
            "AB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98A",
            "E247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D119529A45D6F834566E3025E316A330EF",
            "BB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381",
            "B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC0179",
            "81BC087F2A7065B384B890D3191F2BFA"
        )),
        h("801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB"),
    )
}

#[test]
fn active_authentication_info_names_the_ecdsa_algorithm() {
    // ActiveAuthenticationInfo { aaProtocolObject, version 1, ecdsa-plain-SHA256 }.
    let algorithm = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x01, 0x04, 0x01, 0x03];
    let mut info = tlv::encode(0x06, &[0x67, 0x81, 0x08, 0x01, 0x01, 0x05]);
    info.extend(tlv::encode(0x02, &[1]));
    info.extend(tlv::encode(0x06, &algorithm));
    let file = tlv::encode(0x6E, &tlv::encode(0x31, &tlv::encode(0x30, &info)));
    let infos = SecurityInfos::from_dg14(&file).expect("parses");
    assert_eq!(
        infos.active_authentication_algorithm.as_deref(),
        Some(&algorithm[..])
    );
}
