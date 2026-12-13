//! Passive and Active Authentication against OpenSSL-made fixtures (`fixtures/verify/generate.sh`)
//! and the ICAO 9303 part 11 appendix F worked example.
#![cfg(feature = "verify")]

use cie_emrtd::verify::{
    Digest, TrustStore, VerifyError, check_recovered_message, verify_active_authentication,
    verify_passive_authentication,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/verify/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn trust(chains: &[&str]) -> TrustStore {
    let mut store = TrustStore::new();
    for chain in chains {
        store
            .add(fixture(&format!("{chain}.csca.der")))
            .expect("anchor is accepted");
    }
    store
}

const CHAINS: [(&str, Digest); 3] = [
    ("rsa", Digest::Sha256),
    ("pss", Digest::Sha512),
    ("ecdsa", Digest::Sha256),
];

#[test]
fn passive_authentication_accepts_every_signature_scheme() {
    let (dg1, dg2) = (fixture("dg1.bin"), fixture("dg2.bin"));
    for (chain, digest) in CHAINS {
        let sod = fixture(&format!("{chain}.sod.bin"));
        // The other chains' anchors are present too: the right one must be picked by name and key.
        let report = verify_passive_authentication(
            &sod,
            &[(1, &dg1), (2, &dg2)],
            &trust(&["rsa", "pss", "ecdsa"]),
        )
        .unwrap_or_else(|error| panic!("{chain}: {error}"));
        assert_eq!(report.digest, digest, "{chain}");
        assert_eq!(report.signed_data_groups, [1, 2]);
        assert_eq!(report.verified_data_groups, [1, 2]);
        assert_eq!(report.country_signer, fixture(&format!("{chain}.csca.der")));
        let (not_before, not_after) = report.document_signer_validity;
        // `openssl x509 -days 1000`
        assert_eq!(not_after - not_before, 1000 * 86_400, "{chain}");
        assert!(not_before > 1_780_000_000, "{chain}: {not_before}");
    }
}

#[test]
fn a_subset_of_the_data_groups_can_be_checked() {
    let report = verify_passive_authentication(
        &fixture("rsa.sod.bin"),
        &[(2, &fixture("dg2.bin"))],
        &trust(&["rsa"]),
    )
    .expect("verifies");
    assert_eq!(report.signed_data_groups, [1, 2]);
    assert_eq!(report.verified_data_groups, [2]);
}

#[test]
fn a_modified_data_group_is_caught() {
    let mut dg1 = fixture("dg1.bin");
    *dg1.last_mut().expect("not empty") ^= 1;
    for (chain, _) in CHAINS {
        assert_eq!(
            verify_passive_authentication(
                &fixture(&format!("{chain}.sod.bin")),
                &[(1, &dg1)],
                &trust(&[chain])
            ),
            Err(VerifyError::DataGroupHashMismatch(1)),
        );
    }
}

#[test]
fn a_data_group_outside_the_sod_is_refused() {
    // DG15 is the one that matters: an unsigned DG15 lets a clone pass Active Authentication.
    let dg15 = fixture("aa.rsa.dg15.bin");
    assert_eq!(
        verify_passive_authentication(&fixture("rsa.sod.bin"), &[(15, &dg15)], &trust(&["rsa"])),
        Err(VerifyError::DataGroupNotInSod(15)),
    );
}

#[test]
fn an_unknown_country_signer_is_refused() {
    for (chain, _) in CHAINS {
        let others: Vec<&str> = CHAINS
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| *name != chain)
            .collect();
        let sod = fixture(&format!("{chain}.sod.bin"));
        assert_eq!(
            verify_passive_authentication(&sod, &[], &trust(&others)),
            Err(VerifyError::UntrustedSigner),
            "{chain}"
        );
        assert_eq!(
            verify_passive_authentication(&sod, &[], &TrustStore::new()),
            Err(VerifyError::UntrustedSigner)
        );
    }
}

/// Flips one bit at every position in turn: no byte of EF.SOD may be malleable without the result
/// changing from the accepting report.
#[test]
fn no_single_bit_of_the_sod_can_change_unnoticed() {
    let (dg1, dg2) = (fixture("dg1.bin"), fixture("dg2.bin"));
    for (chain, _) in CHAINS {
        let sod = fixture(&format!("{chain}.sod.bin"));
        let store = trust(&[chain]);
        let groups = [(1, &dg1[..]), (2, &dg2[..])];
        let genuine = verify_passive_authentication(&sod, &groups, &store).expect("verifies");
        let mut accepted = Vec::new();
        for position in 0..sod.len() {
            let mut tampered = sod.clone();
            tampered[position] ^= 0x01;
            if let Ok(report) = verify_passive_authentication(&tampered, &groups, &store) {
                // A flip may land somewhere CMS does not authenticate, but then every conclusion —
                // hashes, digest, the signer certificate byte for byte — must be unchanged.
                assert_eq!(report, genuine, "{chain}: position {position}");
                accepted.push(position);
            }
        }
        // What CMS leaves unauthenticated: the SignedData and SignerInfo version numbers, the
        // digestAlgorithms hint set, and the tags of parameter NULLs. Never the content, the
        // signed attributes, the certificate or the signature.
        eprintln!("{chain}: unauthenticated positions {accepted:?}");
        assert!(accepted.len() <= 24, "{chain}: {accepted:?}");
    }
}

#[test]
fn active_authentication_rsa_and_ecdsa() {
    let challenge: [u8; 8] = hex::decode(fixture("aa.challenge.hex"))
        .expect("hex")
        .try_into()
        .expect("8 bytes");
    let ecdsa_plain_sha256 = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x01, 0x04, 0x01, 0x03];
    let cases = [
        ("rsa", None),
        ("ecdsa", Some(&ecdsa_plain_sha256[..])),
        ("ecdsa", None),
    ];
    for (kind, algorithm) in cases {
        let dg15 = fixture(&format!("aa.{kind}.dg15.bin"));
        let signature = fixture(&format!("aa.{kind}.signature.bin"));
        verify_active_authentication(&dg15, algorithm, &challenge, &signature)
            .unwrap_or_else(|error| panic!("{kind}: {error}"));

        // A replayed signature does not answer a fresh challenge.
        let mut fresh = challenge;
        fresh[7] ^= 1;
        assert!(
            verify_active_authentication(&dg15, algorithm, &fresh, &signature).is_err(),
            "{kind}"
        );
        let mut forged = signature.clone();
        forged[10] ^= 1;
        assert!(
            verify_active_authentication(&dg15, algorithm, &challenge, &forged).is_err(),
            "{kind}"
        );
    }
    // The wrong declared hash must not verify.
    let ecdsa_plain_sha1 = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x01, 0x01, 0x04, 0x01, 0x01];
    assert_eq!(
        verify_active_authentication(
            &fixture("aa.ecdsa.dg15.bin"),
            Some(&ecdsa_plain_sha1),
            &challenge,
            &fixture("aa.ecdsa.signature.bin")
        ),
        Err(VerifyError::ActiveAuthentication)
    );
}

#[test]
fn icao_appendix_f_message_representative() {
    // ICAO 9303 part 11 appendix F, steps 12–18: F as recovered with the public key, RND.IFD.
    let recovered = hex::decode(concat!(
        "6A9D2784A67F8E7C659973EA1AEA25D95B6C8F91E5002F369F0FBDCE8A3CEC19",
        "91B543F1696546C5524CF23A5303CD6C98599F40B79F377B5F3A1406B3B4D8F9",
        "6784D23AA88DB7E1032A405E69325FA91A6E86F5C71AEA978264C4A207446DAD",
        "4E7292E2DCDA3024B47DA8C063AA1E6D22FBD976AB0FE73D94D2D9C6D88127BC"
    ))
    .expect("hex");
    let challenge = [0xF1, 0x73, 0x58, 0x99, 0x74, 0xBF, 0x40, 0xC6];
    assert_eq!(check_recovered_message(&recovered, &challenge), Ok(()));

    let mut other = challenge;
    other[0] ^= 0x80;
    assert_eq!(
        check_recovered_message(&recovered, &other),
        Err(VerifyError::ActiveAuthentication)
    );
    let mut total_recovery = recovered.clone();
    total_recovery[0] = 0x4A;
    assert_eq!(
        check_recovered_message(&total_recovery, &challenge),
        Err(VerifyError::ActiveAuthentication)
    );
}
