//! Replays the worked examples of ICAO Doc 9303 part 11 (8th edition), appendices D, G.1 and G.2.
//!
//! The transport asserts every command byte for byte and answers with the recorded response, and
//! the entropy source returns the document's "random" values, so a pass means the whole exchange
//! — not just the final key — matches the standard.

use std::collections::VecDeque;

use cie_emrtd::access_key::AccessKey;
use cie_emrtd::crypto::Cipher;
use cie_emrtd::reader::{self, file_id};
use cie_emrtd::sm::Command;
use cie_emrtd::{ApduTransport, EmrtdError, Entropy, bac, pace};
use cie_emrtd::{Curve, DhGroup};
use cie_mrz::{MrzValidation, validate_mrz};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).expect("valid hex")
}

struct Replay(VecDeque<(Vec<u8>, Vec<u8>)>);

impl Replay {
    fn new(script: &[(&str, &str)]) -> Self {
        Self(script.iter().map(|(c, r)| (h(c), h(r))).collect())
    }
}

impl ApduTransport for Replay {
    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let (expected, response) = self
            .0
            .pop_front()
            .expect("chip received more commands than the example has");
        assert_eq!(
            hex::encode_upper(command),
            hex::encode_upper(expected),
            "command APDU differs from ICAO 9303"
        );
        Ok(response)
    }
}

struct Scripted(VecDeque<Vec<u8>>);

impl Entropy for Scripted {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EmrtdError> {
        buf.copy_from_slice(
            &self
                .0
                .pop_front()
                .expect("more entropy requested than the example has"),
        );
        Ok(())
    }
}

/// Appendix D.2's TD1 specimen, with its composite check digit corrected from the printed `1`
/// to `2` (see `crates/mrz/tests/icao_specimens.rs`); the BAC fields are untouched.
fn td1_key() -> AccessKey {
    let lines = [
        "I<UTOL898902C<3<<<<<<<<<<<<<<<",
        "6908061F9406236UTO<<<<<<<<<<<2",
        "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
    ];
    let MrzValidation::Valid(mrz) = validate_mrz(&lines.map(String::from)) else {
        panic!("specimen MRZ must validate")
    };
    AccessKey::from_mrz(&mrz).expect("specimen MRZ carries an access key")
}

#[test]
fn mrz_information_matches_appendix_d2() {
    assert_eq!(td1_key(), AccessKey::Mrz("L898902C<369080619406236".into()));
    assert_eq!(
        hex::encode_upper(td1_key().bac_key_seed().unwrap()),
        "239AB9CB282DAF66231DC5A4DF6BFBAE"
    );

    // TD1 with the long-document-number extension.
    let lines = [
        "I<UTOD23145890<7349<<<<<<<<<<<",
        "3407127M9507122UTO<<<<<<<<<<<2",
        "STEVENSON<<PETER<JOHN<<<<<<<<<",
    ];
    let MrzValidation::Valid(mrz) = validate_mrz(&lines.map(String::from)) else {
        panic!("specimen MRZ must validate")
    };
    assert_eq!(
        AccessKey::from_mrz(&mrz).unwrap(),
        AccessKey::Mrz("D23145890734934071279507122".into())
    );
}

#[test]
fn bac_then_read_ef_com_matches_appendix_d() {
    let mut chip = Replay::new(&[
        ("0084000008", "4608F91988702212 9000"),
        (
            "0082000028 72C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F2 5F1448EEA8AD90A7 28",
            "46B9342A41396CD7386BF5803104D7CEDC122B9132139BAF2EEDC94EE178534F 2F2D235D074D7449 9000",
        ),
        (
            "0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800",
            "990290008E08FA855A5D4C50A8ED 9000",
        ),
        (
            "0CB000000D9701048E08ED6705417E96BA5500",
            "8709019FF0EC34F9922651990290008E08AD55CC17140B2DED 9000",
        ),
        (
            "0CB000040D9701128E082EA28A70F3C7B53500",
            "871901FB9235F4E4037F2327DCC8964F1F9B8C30F42C8E2FFF224A990290008E08C8B2787EAEA07D74 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([
        h("781723860C06C226"),
        h("0B795240CB7049B01C19B33E32804F0B"),
    ]));

    let mut sm = bac::authenticate(&mut chip, &mut entropy, &td1_key()).expect("BAC succeeds");
    let ef_com =
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_COM, 0xDF).expect("EF.COM is read");

    assert_eq!(
        hex::encode_upper(ef_com),
        "60145F0104303130365F36063034303030305C026175"
    );
    assert!(chip.0.is_empty(), "every recorded exchange was used");
}

#[test]
fn tampered_response_is_rejected() {
    let mut chip = Replay::new(&[
        ("0084000008", "4608F91988702212 9000"),
        (
            "0082000028 72C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F2 5F1448EEA8AD90A7 28",
            "46B9342A41396CD7386BF5803104D7CEDC122B9132139BAF2EEDC94EE178534F 2F2D235D074D7449 9000",
        ),
        // Status word inside DO'99' flipped from 9000 to 6A82; the checksum no longer covers it.
        (
            "0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800",
            "99026A828E08FA855A5D4C50A8ED 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([
        h("781723860C06C226"),
        h("0B795240CB7049B01C19B33E32804F0B"),
    ]));
    let mut sm = bac::authenticate(&mut chip, &mut entropy, &td1_key()).unwrap();
    assert_eq!(
        reader::read_file(&mut chip, Some(&mut sm), file_id::EF_COM, 0xDF),
        Err(EmrtdError::SmChecksum)
    );
}

#[test]
fn pace_generic_mapping_on_brainpool_p256r1_matches_appendix_g1() {
    let key = AccessKey::Mrz("T22000129364081251010318".into());
    assert_eq!(
        hex::encode_upper(key.pace_key(Cipher::Aes128)),
        "89DED1B26624EC1E634C1989302849DD"
    );

    let mut chip = Replay::new(&[
        ("0022C1A40F 800A04007F00070202040202 830101", "9000"),
        (
            "10860000027C0000",
            "7C12801095A3A016522EE98D01E76CB6B98B42C3 9000",
        ),
        (
            "10860000457C438141 04 7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E
             544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D 00",
            "7C438241 04 824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F57
             30D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C54 9000",
        ),
        (
            "10860000457C438341 04 2DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C
             3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462 00",
            "7C438441 04 9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB
             7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094 9000",
        ),
        (
            "008600000C7C0A8508C2B0BD78D94BA86600",
            "7C0A86083ABB9674BCE93C08 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([
        h("7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99"),
        h("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595"),
    ]));

    let mut sm = pace::authenticate(
        &mut chip,
        &mut entropy,
        &key,
        Curve::BrainpoolP256r1,
        Cipher::Aes128,
    )
    .expect("PACE succeeds");
    assert!(chip.0.is_empty(), "every recorded exchange was used");

    // The example stops at the tokens. Session keys are checked through the first protected
    // command: header and checksum only, so it pins KSmac and the all-zero starting SSC.
    let select = Command {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x04,
        p2: 0x0C,
        data: reader::EMRTD_AID.to_vec(),
        le: None,
    };
    assert_eq!(
        sm.protect(&select).unwrap().len(),
        4 + 1 + (3 + 16) + (2 + 8) + 1
    );
}

#[test]
fn pace_rejects_a_chip_that_cannot_prove_the_password() {
    let mut chip = Replay::new(&[
        ("0022C1A40F 800A04007F00070202040202 830101", "9000"),
        (
            "10860000027C0000",
            "7C12801095A3A016522EE98D01E76CB6B98B42C3 9000",
        ),
        (
            "10860000457C438141 04 7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E
             544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D 00",
            "7C438241 04 824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F57
             30D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C54 9000",
        ),
        (
            "10860000457C438341 04 2DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C
             3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462 00",
            "7C438441 04 9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB
             7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094 9000",
        ),
        // Last byte of the chip's token flipped.
        (
            "008600000C7C0A8508C2B0BD78D94BA86600",
            "7C0A86083ABB9674BCE93C09 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([
        h("7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99"),
        h("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595"),
    ]));
    let key = AccessKey::Mrz("T22000129364081251010318".into());
    let result = pace::authenticate(
        &mut chip,
        &mut entropy,
        &key,
        Curve::BrainpoolP256r1,
        Cipher::Aes128,
    );
    assert!(matches!(result, Err(EmrtdError::MutualAuthentication)));
}

#[test]
fn pace_rejects_a_point_off_the_curve() {
    let mut chip = Replay::new(&[
        ("0022C1A40F 800A04007F00070202040202 830101", "9000"),
        (
            "10860000027C0000",
            "7C12801095A3A016522EE98D01E76CB6B98B42C3 9000",
        ),
        (
            "10860000457C438141 04 7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E
             544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D 00",
            // y-coordinate's last byte changed: no longer on brainpoolP256r1.
            "7C438241 04 824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F57
             30D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C55 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([h(
        "7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99",
    )]));
    let key = AccessKey::Mrz("T22000129364081251010318".into());
    let result = pace::authenticate(
        &mut chip,
        &mut entropy,
        &key,
        Curve::BrainpoolP256r1,
        Cipher::Aes128,
    );
    assert!(matches!(result, Err(EmrtdError::InvalidPoint)));
}

// Appendix G.2: PACE with DH generic mapping on the 1024-bit group of RFC 5114 (parameter id 0),
// AES-128, the MRZ key of G.1. The values are the appendix's own.
const G2_TMAPS: &str = "5265030F751F4AD18B08AC565FC7AC952E41618D";
const G2_TMAPP: &str = concat!(
    "23FB3749EA030D2A25B278D2A562047ADE3F01B74F17A15402CB7352CA7D2B3E",
    "B71C343DB13D1DEBCE9A3666DBCFC920B49174A602CB47965CAA73DC702489A4",
    "4D41DB914DE9613DC5E98C94160551C0DF86274B9359BC0490D01B03AD54022D",
    "CB4F57FAD6322497D7A1E28D46710F461AFE710FBBBC5F8BA166F4311975EC6C",
);
const G2_CMAPP: &str = concat!(
    "78879F57225AA8080D52ED0FC890A4B25336F699AA89A2D3A189654AF70729E6",
    "23EA5738B26381E4DA19E004706FACE7B235C2DBF2F38748312F3C98C2DD4882",
    "A41947B324AA1259AC22579DB93F7085655AF30889DBB845D9E6783FE42C9F24",
    "49400306254C8AE8EE9DD812A804C0B66E8CAFC14F84D8258950A91B44126EE6",
);
const G2_H: &str = concat!(
    "5BABEBEF5B74E5BA94B5C063FDA15F1F1CDE94873EE0A5D3A2FCAB49F258D07F",
    "544F13CB66658C3AFEE9E727389BE3F6CBBBD32128A8C21DD6EEA3CF7091CDDF",
    "B08B8D007D40318DCCA4FFBF51208790FB4BD111E5A968ED6B6F08B26CA87C41",
    "0B3CE0C310CE104EABD16629AA48620C1279270CB0750C0D37C57FFFE302AE7F",
);
const G2_G: &str = concat!(
    "7C9CBFE98F9FBDDA8D143506FA7D9306F4CB17E3C71707AFF5E1C1A123702496",
    "84D64EE37AF44B8DBD9D45BF6023919CBAA027AB97ACC771666C8E98FF483301",
    "BFA4872DEDE9034EDFACB70814166B7F360676829B826BEA57291B5AD69FBC84",
    "EF1E779032A305803F74341793E869742D401325B37EE8565FFCDEE618342DC5",
);
const G2_TES: &str = "89CCD99B0E8D3B1F11E1296DCA68EC53411CF2CA";
const G2_TEP: &str = concat!(
    "907D89E2D425A178AA81AF4A7774EC8E388C115CAE67031E85EECE520BD91155",
    "1B9AE4D04369F29A02626C86FBC6747CC7BC352645B6161A2A42D44EDA80A08F",
    "A8D61B76D3A154AD8A5A51786B0BC07147057871A922212C5F67F43173172236",
    "B7747D1671E6D692A3C7D40A0C3C5CE397545D015C175EB5130551EDBC2EE5D4",
);
const G2_CEP: &str = concat!(
    "075693D9AE941877573E634B6E644F8E60AF17A0076B8B123D9201074D36152B",
    "D8B3A213F53820C42ADC79AB5D0AEEC3AEFB91394DA476BD97B9B14D0A65C1FC",
    "71A0E019CB08AF55E1F729005FBA7E3FA5DC41899238A250767A6D46DB974064",
    "386CD456743585F8E5D90CC8B4004B1F6D866C79CE0584E49687FF61BC29AEA1",
);
const G2_K: &str = concat!(
    "6BABC7B3A72BCD7EA385E4C62DB2625BD8613B24149E146A629311C4CA6698E3",
    "8B834B6A9E9CD7184BA8834AFF5043D436950C4C1E7832367C10CB8C314D40E5",
    "990B0DF7013E64B4549E2270923D06F08CFF6BD3E977DDE6ABE4C31D55C0FA2E",
    "465E553E77BDF75E3193D3834FC26E8EB1EE2FA1E4FC97C18C3F6CFFFE2607FD",
);

#[test]
fn dh_generic_mapping_arithmetic_matches_appendix_g2() {
    let group = DhGroup::from_parameter_id(0).expect("group 0");
    assert_eq!(
        group.power(&group.generator(), &h(G2_TMAPS)),
        Ok(h(G2_TMAPP))
    );
    let shared = group.agree(&h(G2_CMAPP), &h(G2_TMAPS)).expect("H");
    assert_eq!(*shared, h(G2_H));
    let nonce = h("FA5B7E3E49753A0DB9178B7B9BD898C8");
    assert_eq!(group.map_generic(&nonce, &shared), Ok(h(G2_G)));
    assert_eq!(group.power(&h(G2_G), &h(G2_TES)), Ok(h(G2_TEP)));
    assert_eq!(*group.agree(&h(G2_CEP), &h(G2_TES)).expect("K"), h(G2_K));
}

#[test]
fn pace_dh_generic_mapping_matches_appendix_g2() {
    let key = AccessKey::Mrz("T22000129364081251010318".into());
    let mut chip = Replay::new(&[
        ("0022C1A40F 800A04007F00070202040102 830101", "9000"),
        (
            "10860000027C0000",
            "7C1280 10 854D8DF5827FA6852D1A4FA701CDDDCA 9000",
        ),
        (
            &format!("1086000086 7C8183 818180 {G2_TMAPP} 00"),
            &format!("7C8183 828180 {G2_CMAPP} 9000"),
        ),
        (
            &format!("1086000086 7C8183 838180 {G2_TEP} 00"),
            &format!("7C8183 848180 {G2_CEP} 9000"),
        ),
        (
            "008600000C7C0A8508B46DD9BD4D98381F00",
            // The chip adds the reference of its CVCA (87), which PACE without Terminal
            // Authentication ignores.
            "7C1B 8608917F37B5C0E6D8D1 870F444554455354435643413030303033 9000",
        ),
    ]);
    let mut entropy = Scripted(VecDeque::from([h(G2_TMAPS), h(G2_TES)]));
    let protocol = pace::PaceProtocol::dh_generic(
        DhGroup::from_parameter_id(0).expect("group 0"),
        Cipher::Aes128,
    );
    pace::run(&mut chip, &mut entropy, &key, &protocol, false).expect("PACE succeeds");
    assert!(chip.0.is_empty(), "every recorded exchange was used");
}
