//! The CIE's NIS: reading through a software IAS application, and verifying against the
//! OpenSSL-made fixtures of `fixtures/nis/generate.sh`.

mod support;

use cie_emrtd::EmrtdError;
use cie_emrtd::nis;
use support::ias_chip::{Dialect, IasChip};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/nis/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn challenge() -> Vec<u8> {
    hex::decode(fixture("challenge.hex")).expect("hex")
}

#[test]
fn reads_the_files_and_the_signature_in_both_dialects() {
    for dialect in [Dialect::Direct, Dialect::Chained] {
        for max_read in [256, 100, 7] {
            let mut chip = IasChip::new(dialect);
            let read = nis::read(&mut chip, &challenge(), max_read).expect("reads");
            assert_eq!(read.id_servizi, fixture("id_servizi.bin"));
            assert_eq!(read.public_key, fixture("kpub.bin"));
            assert_eq!(read.sod, fixture("sod.bin"));
            assert_eq!(read.internal_authentication, fixture("signature.bin"));
            assert!(chip.max_le <= max_read as usize, "{}", chip.max_le);
            let get_responses = chip.log.iter().filter(|apdu| apdu[1] == 0xC0).count();
            match dialect {
                Dialect::Direct => assert_eq!(get_responses, 0),
                // 256 signature bytes behind 61 00: one GET RESPONSE of 256, or several.
                Dialect::Chained => assert!(get_responses >= 1),
            }
        }
    }
}

#[test]
fn the_nis_and_the_key_hash_come_out_of_the_files() {
    assert_eq!(
        nis::nis(&fixture("id_servizi.bin")).as_deref(),
        Ok("123456789012")
    );
    assert!(nis::nis(b"12345678901").is_err());
    assert!(nis::nis(b"12345678901A").is_err());

    // The filler after the key is not part of H(KPUB).
    let hash = nis::public_key_hash(&fixture("kpub.bin")).expect("a key");
    assert_eq!(
        hex::encode(hash),
        String::from_utf8(fixture("kpub.sha256.hex")).unwrap()
    );
}

#[test]
fn a_card_whose_ias_application_is_not_found_is_still_read() {
    // Seen on a real CIE: SELECT IAS answers 6A82, SELECT CIE succeeds, the files are there.
    let mut chip = IasChip::new(Dialect::Direct);
    chip.has_ias = false;
    let read = nis::read(&mut chip, &challenge(), 256).expect("reads");
    assert_eq!(read.id_servizi, fixture("id_servizi.bin"));
}

#[test]
fn a_card_without_the_cie_application_is_refused() {
    let mut chip = IasChip::new(Dialect::Direct);
    chip.has_ias = false;
    chip.has_cie = false;
    assert_eq!(
        nis::read(&mut chip, &challenge(), 256),
        Err(EmrtdError::StatusWord(0x6A82))
    );
}

#[test]
fn challenges_outside_8_to_64_bytes_are_refused_before_talking_to_the_chip() {
    for length in [0, 7, 65] {
        let mut chip = IasChip::new(Dialect::Direct);
        assert!(matches!(
            nis::read(&mut chip, &vec![0; length], 256),
            Err(EmrtdError::Unsupported(_))
        ));
        assert!(chip.log.is_empty());
    }
}

#[test]
fn new_challenges_are_fresh_and_the_chip_takes_them() {
    let first = nis::new_challenge(&mut cie_emrtd::OsEntropy).expect("entropy");
    let second = nis::new_challenge(&mut cie_emrtd::OsEntropy).expect("entropy");
    assert_ne!(first, second);
    assert!(nis::CHALLENGE_LENGTHS.contains(&first.len()));
}

fn fixture_read() -> nis::NisRead {
    nis::NisRead {
        id_servizi: fixture("id_servizi.bin"),
        public_key: fixture("kpub.bin"),
        sod: fixture("sod.bin"),
        internal_authentication: fixture("signature.bin"),
    }
}

#[test]
fn the_encoded_read_decodes_to_the_same_read() {
    let read = fixture_read();
    let encoded = read.encode();
    assert_eq!(&encoded[..3], [0x80, 0x01, 0x01]);
    assert_eq!(nis::NisRead::decode(&encoded), Ok(read));
}

#[test]
fn a_damaged_or_foreign_encoding_is_refused() {
    let encoded = fixture_read().encode();

    let mut next_version = encoded.clone();
    next_version[2] = 2;
    assert_eq!(
        nis::NisRead::decode(&next_version),
        Err(EmrtdError::Unsupported("NIS read encoding version"))
    );

    let malformed = Err(EmrtdError::Malformed("NIS read encoding"));
    // A field missing, or one too many.
    let without_signature = &encoded[..encoded.len() - fixture("signature.bin").len() - 4];
    assert_eq!(nis::NisRead::decode(without_signature), malformed);
    let mut extra = encoded.clone();
    extra.extend([0x85, 0x01, 0x00]);
    assert_eq!(nis::NisRead::decode(&extra), malformed);
    // An empty field.
    let empty_nis = nis::NisRead {
        id_servizi: Vec::new(),
        ..fixture_read()
    };
    assert_eq!(nis::NisRead::decode(&empty_nis.encode()), malformed);
    // Truncated inside a field.
    assert!(nis::NisRead::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(nis::NisRead::decode(&[]).is_err());
}

#[cfg(feature = "verify")]
mod verify {
    use super::{Dialect, IasChip, challenge, fixture, fixture_read};
    use cie_emrtd::nis::{self, SOD_NUMBER_ID_SERVIZI, SOD_NUMBER_PUBLIC_KEY};
    use cie_emrtd::verify::{
        Digest, TrustStore, VerifyError, verify_nis, verify_nis_internal_authentication,
        verify_nis_passive_authentication, verify_passive_authentication,
    };

    fn trust() -> TrustStore {
        let mut store = TrustStore::new();
        store.add(fixture("csca.der")).expect("anchor");
        store
    }

    #[test]
    fn passive_authentication_covers_the_nis_and_the_key() {
        let report = verify_nis_passive_authentication(
            &fixture("sod.bin"),
            &fixture("id_servizi.bin"),
            &fixture("kpub.bin"),
            &trust(),
        )
        .expect("verifies");
        assert_eq!(
            report.verified_data_groups,
            [SOD_NUMBER_ID_SERVIZI, SOD_NUMBER_PUBLIC_KEY]
        );
        assert_eq!(report.country_signer, fixture("csca.der"));
    }

    #[test]
    fn both_forms_of_ef_sod_verify() {
        // The fixture above is what older cards carry: RSA PKCS#1 v1.5 with SHA-256. Newer ones
        // carry RSASSA-PSS with SHA-512.
        let store = trust();
        for (sod, digest) in [("sod.bin", Digest::Sha256), ("sod.pss.bin", Digest::Sha512)] {
            let report = verify_nis_passive_authentication(
                &fixture(sod),
                &fixture("id_servizi.bin"),
                &fixture("kpub.bin"),
                &store,
            )
            .unwrap_or_else(|error| panic!("{sod}: {error}"));
            assert_eq!(report.digest, digest);
            assert_eq!(
                report.verified_data_groups,
                [SOD_NUMBER_ID_SERVIZI, SOD_NUMBER_PUBLIC_KEY]
            );
        }
    }

    #[test]
    fn filler_after_the_files_is_not_covered() {
        let mut sod = fixture("sod.bin");
        sod.extend([0xFF; 8]);
        let mut kpub = fixture("kpub.bin");
        kpub.extend([0xFF; 8]);
        let mut id_servizi = fixture("id_servizi.bin");
        id_servizi.extend([0x00; 4]);
        verify_nis_passive_authentication(&sod, &id_servizi, &kpub, &trust()).expect("verifies");
    }

    #[test]
    fn a_changed_nis_or_key_or_an_unknown_csca_fails() {
        let (sod, id_servizi, kpub) = (
            fixture("sod.bin"),
            fixture("id_servizi.bin"),
            fixture("kpub.bin"),
        );

        let mut other_nis = id_servizi.clone();
        other_nis[11] = b'9';
        assert_eq!(
            verify_nis_passive_authentication(&sod, &other_nis, &kpub, &trust()),
            Err(VerifyError::DataGroupHashMismatch(SOD_NUMBER_ID_SERVIZI))
        );

        let mut other_key = kpub.clone();
        other_key[100] ^= 1;
        assert_eq!(
            verify_nis_passive_authentication(&sod, &id_servizi, &other_key, &trust()),
            Err(VerifyError::DataGroupHashMismatch(SOD_NUMBER_PUBLIC_KEY))
        );

        let mut foreign = TrustStore::new();
        foreign
            .add(
                std::fs::read(format!(
                    "{}/tests/fixtures/verify/rsa.csca.der",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            verify_nis_passive_authentication(&sod, &id_servizi, &kpub, &foreign),
            Err(VerifyError::UntrustedSigner)
        );
    }

    #[test]
    fn the_icao_verifier_still_takes_data_groups_1_to_16_only() {
        let (id_servizi, kpub) = (fixture("id_servizi.bin"), fixture("kpub.bin"));
        assert_eq!(
            verify_passive_authentication(
                &fixture("sod.bin"),
                &[(1, &id_servizi), (2, &kpub)],
                &trust()
            ),
            Err(VerifyError::Malformed("data group number"))
        );
    }

    #[test]
    fn internal_authentication_checks_the_challenge_and_the_padding() {
        let (kpub, signature) = (fixture("kpub.bin"), fixture("signature.bin"));
        verify_nis_internal_authentication(&kpub, &challenge(), &signature).expect("verifies");

        let mut wrong = challenge();
        wrong[0] ^= 1;
        assert_eq!(
            verify_nis_internal_authentication(&kpub, &wrong, &signature),
            Err(VerifyError::InternalAuthentication)
        );
        // Right challenge, wrong length: the same bytes with one more would need other padding.
        let mut longer = challenge();
        longer.insert(0, 0x00);
        assert_eq!(
            verify_nis_internal_authentication(&kpub, &longer, &signature),
            Err(VerifyError::InternalAuthentication)
        );
        let mut forged = signature.clone();
        forged[10] ^= 1;
        assert!(verify_nis_internal_authentication(&kpub, &challenge(), &forged).is_err());
    }

    #[test]
    fn the_backend_verifies_what_the_app_read_and_sent() {
        // App: signs the backend's challenge and sends the encoding.
        let mut chip = IasChip::new(Dialect::Chained);
        let sent = nis::read(&mut chip, &challenge(), 256)
            .expect("reads")
            .encode();

        // Backend: decodes it and verifies against the challenge it kept.
        let received = nis::NisRead::decode(&sent).expect("decodes");
        let verification = verify_nis(&received, &challenge(), &trust()).expect("has a NIS");
        assert!(verification.is_authentic());
        assert_eq!(verification.nis, "123456789012");
        assert_eq!(
            hex::encode(verification.public_key_hash),
            String::from_utf8(fixture("kpub.sha256.hex")).unwrap()
        );
    }

    #[test]
    fn verify_nis_reports_each_check_on_its_own() {
        let read = fixture_read();

        // Another challenge than the one issued: a replayed signature.
        let mut other = challenge();
        other[0] ^= 1;
        let replayed = verify_nis(&read, &other, &trust()).expect("has a NIS");
        assert!(replayed.passive_authentication.is_ok());
        assert_eq!(
            replayed.internal_authentication,
            Err(VerifyError::InternalAuthentication)
        );
        assert!(!replayed.is_authentic());

        // A challenge the chip would never have been sent.
        let too_short = verify_nis(&read, &challenge()[..7], &trust()).expect("has a NIS");
        assert!(too_short.internal_authentication.is_err());

        // An untrusted issuer: the key proof holds, the NIS is not the issuer's.
        let unanchored = verify_nis(&read, &challenge(), &TrustStore::new()).expect("has a NIS");
        assert_eq!(
            unanchored.passive_authentication,
            Err(VerifyError::UntrustedSigner)
        );
        assert!(unanchored.internal_authentication.is_ok());
        assert!(!unanchored.is_authentic());

        // Nothing to verify.
        let no_nis = nis::NisRead {
            id_servizi: b"ABC".to_vec(),
            ..fixture_read()
        };
        assert!(verify_nis(&no_nis, &challenge(), &trust()).is_err());
    }
}
