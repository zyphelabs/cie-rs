//! A whole document read between the app and the backend: the encoding the app sends, and
//! `verify_document` over the OpenSSL-made fixtures of `fixtures/verify` and
//! `fixtures/document`. Reading itself is in `simulated_chip.rs`.

use cie_emrtd::chip_auth::ChipAuthenticationOutcome;
use cie_emrtd::document::{self, AccessProtocol, DocumentRead};
use cie_emrtd::{EmrtdError, OsEntropy};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// What CAN + NFC brings back from a document with Active Authentication.
fn read() -> DocumentRead {
    DocumentRead {
        access_protocol: AccessProtocol::PaceCan,
        card_access: Some(vec![0x31, 0x00]),
        com: vec![0x60, 0x00],
        sod: fixture("document/sod.bin"),
        data_groups: vec![
            (1, fixture("verify/dg1.bin")),
            (2, fixture("verify/dg2.bin")),
            (15, fixture("document/dg15.bin")),
        ],
        chip_authentication: None,
        active_authentication: Some(fixture("document/aa.signature.bin")),
    }
}

fn chip_authentication(key_id: Option<Vec<u8>>) -> ChipAuthenticationOutcome {
    ChipAuthenticationOutcome {
        oid: vec![0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x02],
        key_id,
        chip_public_key: vec![0x04; 65],
        terminal_public_key: vec![0x05; 65],
    }
}

#[test]
fn the_encoded_read_decodes_to_the_same_read() {
    let full = DocumentRead {
        chip_authentication: Some(chip_authentication(Some(vec![0x01]))),
        ..read()
    };
    let without_key_id = DocumentRead {
        chip_authentication: Some(chip_authentication(None)),
        ..read()
    };
    // A BAC document: no EF.CardAccess, no Chip or Active Authentication.
    let bare = DocumentRead {
        access_protocol: AccessProtocol::Bac,
        card_access: None,
        data_groups: vec![(1, fixture("verify/dg1.bin"))],
        chip_authentication: None,
        active_authentication: None,
        ..read()
    };
    for read in [read(), full, without_key_id, bare] {
        let encoded = read.encode();
        assert_eq!(&encoded[..3], [0xC1, 0x01, 0x01]);
        assert_eq!(DocumentRead::decode(&encoded), Ok(read));
    }
}

#[test]
fn a_data_group_past_64_kib_survives_the_encoding() {
    // A DG2 with a large portrait needs a three-byte length.
    let large = DocumentRead {
        data_groups: vec![(2, vec![0x75; 70_000])],
        ..read()
    };
    assert_eq!(DocumentRead::decode(&large.encode()), Ok(large));
}

#[test]
fn a_damaged_or_foreign_encoding_is_refused() {
    let read = read();
    let encoded = read.encode();
    let malformed = Err(EmrtdError::Malformed("document read encoding"));

    let mut next_version = encoded.clone();
    next_version[2] = 2;
    assert_eq!(
        DocumentRead::decode(&next_version),
        Err(EmrtdError::Unsupported("document read encoding version"))
    );
    let mut unknown_protocol = encoded.clone();
    unknown_protocol[5] = 9;
    assert_eq!(DocumentRead::decode(&unknown_protocol), malformed);

    // The same data group twice, or one with nothing in it.
    let twice = DocumentRead {
        data_groups: vec![(1, vec![0x61, 0x00]), (1, vec![0x61, 0x00])],
        ..read.clone()
    };
    assert_eq!(DocumentRead::decode(&twice.encode()), malformed);
    let empty = DocumentRead {
        data_groups: vec![(1, Vec::new())],
        ..read.clone()
    };
    assert_eq!(DocumentRead::decode(&empty.encode()), malformed);
    // No EF.SOD.
    let no_sod = DocumentRead {
        sod: Vec::new(),
        ..read.clone()
    };
    assert_eq!(DocumentRead::decode(&no_sod.encode()), malformed);
    // A field after the last, or the fields of another message.
    let mut extra = encoded.clone();
    extra.extend([0x88, 0x01, 0x00]);
    assert_eq!(DocumentRead::decode(&extra), malformed);
    let nis = cie_emrtd::nis::NisRead {
        id_servizi: vec![1],
        public_key: vec![2],
        sod: vec![3],
        internal_authentication: vec![4],
    };
    assert_eq!(DocumentRead::decode(&nis.encode()), malformed);
    assert!(cie_emrtd::nis::NisRead::decode(&encoded).is_err());
    assert!(DocumentRead::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(DocumentRead::decode(&[]).is_err());
}

#[test]
fn new_challenges_are_fresh() {
    let first = document::new_challenge(&mut OsEntropy).expect("entropy");
    let second = document::new_challenge(&mut OsEntropy).expect("entropy");
    assert_ne!(first, second);
}

#[cfg(feature = "verify")]
mod verify {
    use super::{chip_authentication, fixture, read};
    use cie_emrtd::document::DocumentRead;
    use cie_emrtd::verify::{Check, TrustStore, VerifyError, verify_document};

    fn trust() -> TrustStore {
        let mut store = TrustStore::new();
        store.add(fixture("document/csca.der")).expect("anchor");
        store
    }

    fn challenge() -> Vec<u8> {
        hex::decode(fixture("document/aa.challenge.hex")).expect("hex")
    }

    #[test]
    fn the_backend_verifies_what_the_app_read_and_sent() {
        // App: sends the encoding. Backend: decodes it and verifies against its own challenge.
        let received = DocumentRead::decode(&read().encode()).expect("decodes");
        let verification = verify_document(&received, Some(&challenge()), &trust());
        let passive = verification
            .passive_authentication
            .as_ref()
            .expect("verifies");
        assert_eq!(passive.verified_data_groups, [1, 2, 15]);
        assert_eq!(verification.active_authentication, Check::Passed);
        assert!(matches!(
            verification.chip_authentication,
            Check::NotPerformed(_)
        ));
        assert!(verification.is_authentic() && verification.is_original());
    }

    #[test]
    fn a_replayed_or_missing_active_authentication_is_not_an_original_chip() {
        let mut other = challenge();
        other[0] ^= 1;
        let replayed = verify_document(&read(), Some(&other), &trust());
        assert!(replayed.passive_authentication.is_ok());
        assert!(matches!(replayed.active_authentication, Check::Failed(_)));
        assert!(!replayed.is_authentic() && !replayed.is_original());

        // The reader was sent no challenge: nothing failed, nothing was proven either.
        let unsigned = DocumentRead {
            active_authentication: None,
            ..read()
        };
        let verification = verify_document(&unsigned, None, &trust());
        assert!(matches!(
            verification.active_authentication,
            Check::NotPerformed(_)
        ));
        assert!(verification.is_authentic() && !verification.is_original());

        // A signature, and the verifier that kept no challenge for it.
        let unchecked = verify_document(&read(), None, &trust());
        assert!(matches!(unchecked.active_authentication, Check::Failed(_)));
        let wrong_length = verify_document(&read(), Some(&challenge()[..7]), &trust());
        assert!(matches!(
            wrong_length.active_authentication,
            Check::Failed(_)
        ));
    }

    #[test]
    fn a_key_the_document_signer_never_saw_proves_nothing() {
        // The same DG15 and signature under an EF.SOD that covers DG1 and DG2 only: a cloned
        // chip would ship its own key just like this.
        let clone = DocumentRead {
            sod: fixture("verify/rsa.sod.bin"),
            ..read()
        };
        let mut store = TrustStore::new();
        store.add(fixture("verify/rsa.csca.der")).expect("anchor");
        let verification = verify_document(&clone, Some(&challenge()), &store);
        assert_eq!(
            verification.passive_authentication,
            Err(VerifyError::DataGroupNotInSod(15))
        );
        assert_eq!(
            verification.active_authentication,
            Check::Failed("DG15 did not pass Passive Authentication".to_owned())
        );
        assert!(!verification.is_authentic());
    }

    #[test]
    fn chip_authentication_counts_only_with_a_signed_dg14() {
        let claimed = DocumentRead {
            chip_authentication: Some(chip_authentication(None)),
            ..read()
        };
        let verification = verify_document(&claimed, Some(&challenge()), &trust());
        assert_eq!(
            verification.chip_authentication,
            Check::Failed("DG14 was not read".to_owned())
        );
        assert!(!verification.is_authentic());
    }

    #[test]
    fn an_unknown_country_signer_is_refused() {
        let verification = verify_document(&read(), Some(&challenge()), &TrustStore::new());
        assert_eq!(
            verification.passive_authentication,
            Err(VerifyError::UntrustedSigner)
        );
        assert!(!verification.is_authentic());
    }
}
