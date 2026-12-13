//! ICAO 9303 machine-readable-zone (MRZ) layout parsing and check-digit validation.
//!
//! Supported layouts from ICAO Doc 9303 Parts 4-7: TD1 (3×30, ID cards), TD2 (2×36), TD3 (2×44, passports), and the MRV-A
//! (2×44) / MRV-B (2×36) visa formats, distinguished from TD3/TD2 by the leading `V`.
//!
//! The TD1 long-document-number extension (number > 9 characters continuing into the
//! optional-data field, its check digit placed directly after the continuation, then `<`
//! fillers) is supported; without it, genuine documents using the extension would read as
//! check-digit forgeries.

/// The recognized MRZ layout of a validated zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzFormat {
    Td1,
    Td2,
    Td3,
    MrvA,
    MrvB,
}

/// Fields parsed out of a check-digit-valid MRZ, for cross-checking against the visual zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MrzData {
    pub format: MrzFormat,
    /// Document code as printed (first two characters, `<` fillers stripped), e.g. `P`, `ID`, `V`.
    pub document_code: String,
    /// Issuing state or organization, three characters as printed.
    pub issuing_state: String,
    /// Document number with trailing `<` fillers stripped (includes the TD1 extension, if any).
    pub document_number: String,
    pub nationality: String,
    /// `YYMMDD` as printed. May contain `<` for officially-unknown components — callers must
    /// only compare fully-numeric dates against the visual zone.
    pub date_of_birth: String,
    /// `YYMMDD` as printed; same caveat as `date_of_birth`.
    pub expiry_date: String,
}

/// Outcome of validating a transcribed MRZ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrzValidation {
    /// Character set, line count, or line lengths match no supported ICAO 9303 layout.
    UnknownFormat,
    /// A recognized layout whose check digits do not verify — the strongest deterministic
    /// fabrication signal this module can produce, since a transcription error and a forged
    /// zone are indistinguishable here and both warrant a rescan.
    CheckDigitFailure { failed: Vec<&'static str> },
    /// Every check digit the layout defines verified.
    Valid(MrzData),
}

/// Validates transcribed MRZ lines against the ICAO 9303 layouts and their check digits.
///
/// Input lines are expected pre-normalized (uppercase, no spaces) — the caller strips
/// whitespace; anything outside `A-Z`, `0-9`, `<` is `UnknownFormat`, not a panic.
pub fn validate_mrz(lines: &[String]) -> MrzValidation {
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    if lines.is_empty() || lines.iter().any(|line| !is_mrz_charset(line)) {
        return MrzValidation::UnknownFormat;
    }
    match (lines.len(), lines[0].len()) {
        (2, 44) if lines[1].len() == 44 => validate_two_line(lines[0], lines[1], true),
        (2, 36) if lines[1].len() == 36 => validate_two_line(lines[0], lines[1], false),
        (3, 30) if lines[1].len() == 30 && lines[2].len() == 30 => validate_td1(lines[0], lines[1]),
        _ => MrzValidation::UnknownFormat,
    }
}

fn is_mrz_charset(line: &str) -> bool {
    !line.is_empty()
        && line.chars().all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '<'
        })
}

/// How far a single line may deviate from its canonical width before `normalize_filler_widths`
/// refuses to reconcile it. Three characters covers the miscount of a filler run; beyond that
/// the transcription has lost something that is not padding, and silently reshaping it would
/// manufacture a well-formed zone out of a badly-read one.
const MAX_FILLER_DRIFT: usize = 3;

/// Restores the canonical line widths of an MRZ whose *trailing filler* was miscounted.
///
/// The `<` run at the end of a filler-terminated field carries no information: its length is
/// fully determined by the layout's fixed field widths. Asking a transcriber — human, OCR, or
/// model — to reproduce a derivable quantity and then hard-failing on an off-by-one throws away
/// an otherwise perfectly good zone, which is what `UnknownFormat` used to do for a single
/// surplus `<`.
///
/// This is deliberately *not* a repair of the zone's content. Only trailing `<` are added or
/// removed, and only on lines whose last field is filler by layout:
///
/// - TD3/TD2 line 1 and TD1 lines 1 and 3 end in a filler-padded name or optional-data field.
/// - MRV-A/MRV-B line 2 ends in optional data, since visas define no composite check digit.
/// - TD3/TD2 line 2 and TD1 line 2 end in the composite check digit. There a surplus `<` is
///   corruption, not padding, so those lines must match their canonical width exactly or the
///   whole zone is left alone.
///
/// A reconstruction is never trusted on its own: the caller runs `validate_mrz` afterwards, and
/// a wrong one would have to coincidentally satisfy the 7-3-1 mod 10 arithmetic across several
/// independent fields. Returns `None` when no layout fits, when a line drifts too far, or when
/// the surplus characters are not filler — all cases where the caller should keep the original.
pub fn normalize_filler_widths(lines: &[String]) -> Option<Vec<String>> {
    if lines.is_empty() || lines.iter().any(|line| !is_mrz_charset(line)) {
        return None;
    }

    // The document code survives even a badly-counted zone (it is the first character of an
    // intact prefix), and it is the only thing that distinguishes a visa's filler-terminated
    // second line from a passport's check-digit-terminated one.
    let is_visa = lines[0].starts_with('V');
    // (canonical width, whether the last line's tail is filler)
    let (width, last_line_is_filler_terminated) = match lines.len() {
        3 => (30, true),
        2 => {
            // 36 and 44 are eight apart, so nearest-width selection stays unambiguous well
            // beyond the drift this function is willing to absorb.
            let observed = lines.iter().map(String::len).max()?;
            let width = if observed.abs_diff(44) <= observed.abs_diff(36) {
                44
            } else {
                36
            };
            (width, is_visa)
        }
        _ => return None,
    };

    let mut normalized = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        let is_last = index + 1 == lines.len();
        // TD1's middle line ends in the composite check digit just as a passport's second line
        // does; only the final line of a three-line zone is names.
        let adjustable = if lines.len() == 3 {
            index != 1
        } else {
            !is_last || last_line_is_filler_terminated
        };

        if line.len() == width {
            normalized.push(line.clone());
            continue;
        }
        if !adjustable || line.len().abs_diff(width) > MAX_FILLER_DRIFT {
            return None;
        }
        if line.len() > width {
            // Only a surplus of filler may be dropped. Anything else is a real character, and
            // trimming it would move every field boundary to its left.
            if !line[width..].chars().all(|character| character == '<') {
                return None;
            }
            normalized.push(line[..width].to_string());
        } else {
            let mut padded = line.clone();
            padded.push_str(&"<".repeat(width - line.len()));
            normalized.push(padded);
        }
    }
    Some(normalized)
}

/// ICAO 9303 check digit: characters valued `0-9` → 0-9, `A-Z` → 10-35, `<` → 0, weighted
/// cyclically 7-3-1, summed modulo 10.
pub fn compute_check_digit(data: &str) -> u32 {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    data.chars()
        .enumerate()
        .map(|(index, character)| {
            let value = match character {
                '0'..='9' => character as u32 - '0' as u32,
                'A'..='Z' => character as u32 - 'A' as u32 + 10,
                _ => 0,
            };
            value * WEIGHTS[index % 3]
        })
        .sum::<u32>()
        % 10
}

fn digit_matches(data: &str, digit: char) -> bool {
    digit.is_ascii_digit() && (digit as u32 - '0' as u32) == compute_check_digit(data)
}

fn strip_fillers(field: &str) -> String {
    field.trim_end_matches('<').to_string()
}

/// TD3 (passports), TD2, and the MRV-A/MRV-B visa layouts. `long` distinguishes the 44-column
/// forms (TD3/MRV-A) from the 36-column ones (TD2/MRV-B). Visas (`V` document code) define no
/// composite check digit and no personal-number check digit.
fn validate_two_line(line1: &str, line2: &str, long: bool) -> MrzValidation {
    let is_visa = line1.starts_with('V');
    let format = match (is_visa, long) {
        (true, true) => MrzFormat::MrvA,
        (true, false) => MrzFormat::MrvB,
        (false, true) => MrzFormat::Td3,
        (false, false) => MrzFormat::Td2,
    };

    let mut failed = Vec::new();
    if !digit_matches(&line2[0..9], line2.as_bytes()[9] as char) {
        failed.push("document number");
    }
    if !digit_matches(&line2[13..19], line2.as_bytes()[19] as char) {
        failed.push("date of birth");
    }
    if !digit_matches(&line2[21..27], line2.as_bytes()[27] as char) {
        failed.push("expiry date");
    }
    match format {
        MrzFormat::Td3 => {
            // Personal number [28..42] + its check digit [42]: an empty (all-filler) field may
            // carry `<` or `0` as its check digit — both are valid per Doc 9303 Part 4.
            let personal = &line2[28..42];
            let personal_digit = line2.as_bytes()[42] as char;
            let empty_personal_ok = personal.chars().all(|c| c == '<') && personal_digit == '<';
            if !empty_personal_ok && !digit_matches(personal, personal_digit) {
                failed.push("personal number");
            }
            let composite = format!("{}{}{}", &line2[0..10], &line2[13..20], &line2[21..43]);
            if !digit_matches(&composite, line2.as_bytes()[43] as char) {
                failed.push("composite");
            }
        }
        MrzFormat::Td2 => {
            let composite = format!("{}{}{}", &line2[0..10], &line2[13..20], &line2[21..35]);
            if !digit_matches(&composite, line2.as_bytes()[35] as char) {
                failed.push("composite");
            }
        }
        MrzFormat::MrvA | MrzFormat::MrvB | MrzFormat::Td1 => {}
    }
    if !failed.is_empty() {
        return MrzValidation::CheckDigitFailure { failed };
    }

    MrzValidation::Valid(MrzData {
        format,
        document_code: strip_fillers(&line1[0..2]),
        issuing_state: strip_fillers(&line1[2..5]),
        document_number: strip_fillers(&line2[0..9]),
        nationality: strip_fillers(&line2[10..13]),
        date_of_birth: line2[13..19].to_string(),
        expiry_date: line2[21..27].to_string(),
    })
}

/// TD1 (3×30 ID cards). Line 3 carries only names, which this module does not compare
/// (MRZ names are truncated and transliterated; matching them against the visual zone
/// produces false fraud signals for genuine documents).
fn validate_td1(line1: &str, line2: &str) -> MrzValidation {
    let mut failed = Vec::new();

    // Document number [5..14] with check digit [14] — or, when [14] is `<`, the ICAO
    // long-number extension: the number continues into the optional-data field with its check
    // digit placed directly after the last character, then `<` fillers.
    let document_number = if line1.as_bytes()[14] as char == '<' {
        let optional = &line1[15..30];
        let segment = &optional[..optional.find('<').unwrap_or(optional.len())];
        let full_number = format!(
            "{}{}",
            &line1[5..14],
            &segment[..segment.len().saturating_sub(1)]
        );
        match segment.chars().last() {
            Some(digit) if segment.len() >= 2 && digit_matches(&full_number, digit) => full_number,
            _ => {
                failed.push("document number");
                strip_fillers(&line1[5..14])
            }
        }
    } else {
        if !digit_matches(&line1[5..14], line1.as_bytes()[14] as char) {
            failed.push("document number");
        }
        strip_fillers(&line1[5..14])
    };

    if !digit_matches(&line2[0..6], line2.as_bytes()[6] as char) {
        failed.push("date of birth");
    }
    if !digit_matches(&line2[8..14], line2.as_bytes()[14] as char) {
        failed.push("expiry date");
    }
    let composite = format!(
        "{}{}{}{}",
        &line1[5..30],
        &line2[0..7],
        &line2[8..15],
        &line2[18..29]
    );
    if !digit_matches(&composite, line2.as_bytes()[29] as char) {
        failed.push("composite");
    }
    if !failed.is_empty() {
        return MrzValidation::CheckDigitFailure { failed };
    }

    MrzValidation::Valid(MrzData {
        format: MrzFormat::Td1,
        document_code: strip_fillers(&line1[0..2]),
        issuing_state: strip_fillers(&line1[2..5]),
        document_number,
        nationality: strip_fillers(&line2[15..18]),
        date_of_birth: line2[0..6].to_string(),
        expiry_date: line2[8..14].to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|line| line.to_string()).collect()
    }

    /// The ICAO Doc 9303 Part 4 TD3 specimen (Utopia / ERIKSSON) — every check digit,
    /// including the empty-adjacent personal number and the composite, verifies.
    #[test]
    fn td3_specimen_is_valid() {
        let result = validate_mrz(&lines(&[
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
            "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
        ]));
        let MrzValidation::Valid(data) = result else {
            panic!("expected Valid, got {result:?}");
        };
        assert_eq!(data.format, MrzFormat::Td3);
        assert_eq!(data.document_code, "P");
        assert_eq!(data.issuing_state, "UTO");
        assert_eq!(data.document_number, "L898902C3");
        assert_eq!(data.nationality, "UTO");
        assert_eq!(data.date_of_birth, "740812");
        assert_eq!(data.expiry_date, "120415");
    }

    #[test]
    fn td3_with_flipped_digit_fails_the_document_number_and_composite() {
        // Same specimen with the document-number check digit 6 → 7.
        let result = validate_mrz(&lines(&[
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
            "L898902C37UTO7408122F1204159ZE184226B<<<<<10",
        ]));
        let MrzValidation::CheckDigitFailure { failed } = result else {
            panic!("expected CheckDigitFailure, got {result:?}");
        };
        assert!(failed.contains(&"document number"), "got: {failed:?}");
        assert!(failed.contains(&"composite"), "got: {failed:?}");
    }

    #[test]
    fn td1_is_valid() {
        let result = validate_mrz(&lines(&[
            "I<UTOD231458907<<<<<<<<<<<<<<<",
            "7408122F1204159UTO<<<<<<<<<<<6",
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
        ]));
        let MrzValidation::Valid(data) = result else {
            panic!("expected Valid, got {result:?}");
        };
        assert_eq!(data.format, MrzFormat::Td1);
        assert_eq!(data.document_code, "I");
        assert_eq!(data.document_number, "D23145890");
        assert_eq!(data.date_of_birth, "740812");
        assert_eq!(data.expiry_date, "120415");
    }

    /// TD1 long-document-number extension: `D23145890124` (12 characters) spills into the
    /// optional-data field — `<` at the nominal check-digit slot, then the continuation with
    /// its check digit directly appended, then fillers.
    #[test]
    fn td1_long_document_number_extension_is_valid() {
        let result = validate_mrz(&lines(&[
            "I<UTOD23145890<1244<<<<<<<<<<<",
            "7408122F1204159UTO<<<<<<<<<<<2",
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
        ]));
        let MrzValidation::Valid(data) = result else {
            panic!("expected Valid, got {result:?}");
        };
        assert_eq!(data.document_number, "D23145890124");
    }

    #[test]
    fn mrv_a_visa_without_composite_is_valid() {
        let result = validate_mrz(&lines(&[
            "V<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
            "L8988901C4UTO7408122F9612109<<<<<<<<<<<<<<<<",
        ]));
        let MrzValidation::Valid(data) = result else {
            panic!("expected Valid, got {result:?}");
        };
        assert_eq!(data.format, MrzFormat::MrvA);
        assert_eq!(data.document_code, "V");
        assert_eq!(data.document_number, "L8988901C");
    }

    /// The case this exists for: a transcriber miscounts the filler run on the name line, and a
    /// single surplus `<` turns a perfectly good passport into `UnknownFormat`. After
    /// normalization the zone validates, and its check digits — untouched by the reconstruction
    /// — are what confirm it.
    #[test]
    fn a_surplus_filler_on_the_name_line_is_reconciled_and_still_validates() {
        let mangled = lines(&[
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<<",
            "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
        ]);
        assert_eq!(
            validate_mrz(&mangled),
            MrzValidation::UnknownFormat,
            "precondition: strict validation rejects it"
        );

        let normalized = normalize_filler_widths(&mangled)
            .expect("a surplus trailing filler must be reconcilable");
        assert_eq!(normalized[0].len(), 44);
        assert!(matches!(validate_mrz(&normalized), MrzValidation::Valid(_)));
    }

    /// The converse direction: a dropped filler is padded back, because the run length is
    /// derivable from the layout rather than observed.
    #[test]
    fn a_missing_filler_on_the_name_line_is_padded_back() {
        let mangled = lines(&[
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<",
            "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
        ]);
        let normalized =
            normalize_filler_widths(&mangled).expect("a short filler run must be reconcilable");
        assert_eq!(
            normalized[0],
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
        );
        assert!(matches!(validate_mrz(&normalized), MrzValidation::Valid(_)));
    }

    /// The line that ends in the composite check digit is never reshaped: there a surplus
    /// character is corruption, and trimming it would fabricate a zone whose arithmetic
    /// accidentally works out.
    #[test]
    fn a_check_digit_terminated_line_is_never_reshaped() {
        assert_eq!(
            normalize_filler_widths(&lines(&[
                "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
                "L898902C36UTO7408122F1204159ZE184226B<<<<<10<",
            ])),
            None
        );
        // TD1's middle line ends in the composite check digit too.
        assert_eq!(
            normalize_filler_widths(&lines(&[
                "I<UTOD231458907<<<<<<<<<<<<<<<",
                "7408122F1204159UTO<<<<<<<<<<<6<",
                "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
            ])),
            None
        );
    }

    /// A visa's second line ends in optional data, not a composite check digit, so it is
    /// filler-terminated and may be reconciled — unlike a passport's.
    #[test]
    fn a_visa_second_line_is_filler_terminated_and_reconcilable() {
        let normalized = normalize_filler_widths(&lines(&[
            "V<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
            "L8988901C4UTO7408122F9612109<<<<<<<<<<<<<<<<<",
        ]))
        .expect("MRV-A line 2 ends in optional data");
        assert_eq!(normalized[1].len(), 44);
        assert!(matches!(validate_mrz(&normalized), MrzValidation::Valid(_)));
    }

    /// Surplus that is not filler is a real character in the wrong place, not a miscounted run.
    #[test]
    fn surplus_that_is_not_filler_is_refused() {
        assert_eq!(
            normalize_filler_widths(&lines(&[
                "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<X",
                "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
            ])),
            None
        );
    }

    /// Beyond the drift bound the transcription has lost something that is not padding; a zone
    /// reshaped that far would be manufactured rather than reconciled.
    #[test]
    fn drift_beyond_the_bound_is_refused() {
        assert_eq!(
            normalize_filler_widths(&lines(&[
                "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<<<<<",
                "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
            ])),
            None
        );
    }

    /// A zone that is already canonical passes through untouched, so the caller can normalize
    /// unconditionally and only report a reconstruction when one actually happened.
    #[test]
    fn a_canonical_zone_is_returned_unchanged() {
        let canonical = lines(&[
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
            "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
        ]);
        assert_eq!(
            normalize_filler_widths(&canonical).as_ref(),
            Some(&canonical)
        );
    }

    #[test]
    fn unknown_layouts_and_charsets_are_not_validated() {
        for case in [
            vec!["P<UTOERIKSSON".to_string()],
            vec!["p<utoeriksson<<anna<maria<<<<<<<<<<<<<<<<<<<".to_string(); 2],
            vec!["<".repeat(31); 3],
            vec![],
        ] {
            assert_eq!(
                validate_mrz(&case),
                MrzValidation::UnknownFormat,
                "case: {case:?}"
            );
        }
    }
}
