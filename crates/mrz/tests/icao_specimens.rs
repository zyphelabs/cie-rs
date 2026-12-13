use cie_mrz::{MrzFormat, MrzValidation, validate_mrz};

fn validate(lines: &[&str]) -> MrzValidation {
    validate_mrz(&lines.iter().map(|l| l.to_string()).collect::<Vec<_>>())
}

#[test]
fn part_4_td3_specimen() {
    let MrzValidation::Valid(mrz) = validate(&[
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ]) else {
        panic!("ICAO 9303 part 4 specimen must validate")
    };
    assert_eq!(mrz.format, MrzFormat::Td3);
    assert_eq!(
        (
            mrz.document_number.as_str(),
            mrz.date_of_birth.as_str(),
            mrz.expiry_date.as_str()
        ),
        ("L898902C3", "740812", "120415")
    );
}

#[test]
fn part_6_td2_specimen() {
    assert!(matches!(
        validate(&[
            "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<",
            "D231458907UTO7408122F1204159<<<<<<<6"
        ]),
        MrzValidation::Valid(_)
    ));
}

/// Part 11 appendix D.2 prints these two specimens with a composite check digit that does not
/// verify (`1` and `8`; the arithmetic gives `2`). The appendix is informative and only uses
/// the three BAC fields, so the slip is harmless there — but the zones must not pass here.
#[test]
fn part_11_appendix_d_specimens_have_a_wrong_composite_digit() {
    let failed = MrzValidation::CheckDigitFailure {
        failed: vec!["composite"],
    };
    assert_eq!(
        validate(&[
            "I<UTOL898902C<3<<<<<<<<<<<<<<<",
            "6908061F9406236UTO<<<<<<<<<<<1",
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<"
        ]),
        failed
    );
    assert_eq!(
        validate(&[
            "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<",
            "L898902C<3UTO6908061F9406236<<<<<<<8"
        ]),
        failed
    );
}
