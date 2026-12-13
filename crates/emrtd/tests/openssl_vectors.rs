//! Curve and group arithmetic checked against OpenSSL. `fixtures/ecdh_openssl.txt` holds, per
//! curve, a private key, a peer public key and the shared secret `openssl pkeyutl -derive`
//! computed; `fixtures/dh_openssl.txt` the same per standardized DH group (RFC 5114).
//!
//! `fixtures/ec_explicit/` holds, per curve, a key OpenSSL generated with its curve spelled out
//! as explicit `ECParameters`, as eMRTDs encode DG14 and DG15 keys.
//!
//! The ICAO worked examples pin brainpoolP256r1 and the 1024-bit DH group only; this covers the
//! rest with an implementation that shares no code with this crate.

use cie_emrtd::{Curve, DhGroup, EmrtdError, security_info, tlv};

fn decode(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("hex")
}

fn strip(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..]
}

const CURVE_NAMES: [(&str, Curve); 11] = [
    ("prime192v1", Curve::P192),
    ("brainpoolP192r1", Curve::BrainpoolP192r1),
    ("secp224r1", Curve::P224),
    ("brainpoolP224r1", Curve::BrainpoolP224r1),
    ("prime256v1", Curve::P256),
    ("brainpoolP256r1", Curve::BrainpoolP256r1),
    ("brainpoolP320r1", Curve::BrainpoolP320r1),
    ("secp384r1", Curve::P384),
    ("brainpoolP384r1", Curve::BrainpoolP384r1),
    ("brainpoolP512r1", Curve::BrainpoolP512r1),
    ("secp521r1", Curve::P521),
];

fn explicit_fixture(name: &str, extension: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/ec_explicit/{name}.{extension}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn parse_spki(der: &[u8]) -> Result<(Curve, Vec<u8>), EmrtdError> {
    security_info::ec_public_key(&tlv::expect_object(der, 0x30)?)
}

/// Every curve's explicit parameters, as OpenSSL writes them, name the curve; and the public key
/// OpenSSL derived from the private scalar is the one `base_mul` derives, which pins the
/// generator of each curve.
#[test]
fn explicit_parameters_from_openssl_name_every_curve_and_its_generator() {
    for (name, curve) in CURVE_NAMES {
        let (parsed, public) = parse_spki(&explicit_fixture(name, "spki.der")).expect(name);
        assert_eq!(parsed, curve, "{name}");
        let hex = String::from_utf8(explicit_fixture(name, "key.hex")).expect("utf-8");
        let private = decode(hex.trim());
        let mut scalar = vec![0u8; curve.field_len() - strip(&private).len()];
        scalar.extend(strip(&private));
        assert_eq!(curve.base_mul(&scalar).expect(name), public, "{name}");
    }
}

/// Parameters that share P-256's prime but not its generator are not P-256.
#[test]
fn explicit_parameters_with_another_generator_are_unsupported() {
    let der = explicit_fixture("prime256v1", "spki.der");
    let generator = Curve::P256.base_mul(&[1]).expect("G");
    let doubled = Curve::P256.base_mul(&[2]).expect("2G");
    let at = der
        .windows(generator.len())
        .position(|window| window == generator.as_slice())
        .expect("the base point is spelled out");
    let mut tampered = der.clone();
    tampered[at..at + doubled.len()].copy_from_slice(&doubled);
    assert_eq!(
        parse_spki(&tampered),
        Err(EmrtdError::Unsupported("explicit curve parameters"))
    );
}

#[test]
fn ecdh_matches_openssl_on_every_curve() {
    let vectors = include_str!("fixtures/ecdh_openssl.txt");
    let mut seen = Vec::new();
    for line in vectors.lines() {
        let [name, private, peer, secret] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("malformed vector: {line}");
        };
        let curve = match name {
            "prime192v1" => Curve::P192,
            "brainpoolP192r1" => Curve::BrainpoolP192r1,
            "secp224r1" => Curve::P224,
            "brainpoolP224r1" => Curve::BrainpoolP224r1,
            "prime256v1" => Curve::P256,
            "brainpoolP256r1" => Curve::BrainpoolP256r1,
            "brainpoolP320r1" => Curve::BrainpoolP320r1,
            "secp384r1" => Curve::P384,
            "brainpoolP384r1" => Curve::BrainpoolP384r1,
            "brainpoolP512r1" => Curve::BrainpoolP512r1,
            "secp521r1" => Curve::P521,
            other => panic!("unexpected curve {other}"),
        };
        let shared = curve
            .mul(&decode(peer), strip(&decode(private)))
            .expect("ECDH");
        assert_eq!(
            curve.x_coordinate(&shared).expect("x"),
            decode(secret),
            "{name}"
        );
        seen.push(curve);
    }
    seen.sort_by_key(|curve| Curve::ALL.iter().position(|c| c == curve));
    assert_eq!(seen, Curve::ALL);
}

#[test]
fn dh_matches_openssl_on_every_standardized_group() {
    let vectors = include_str!("fixtures/dh_openssl.txt");
    let mut seen = Vec::new();
    for line in vectors.lines() {
        let [id, private, peer, secret] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("malformed vector: {line}");
        };
        let id: u8 = id.parse().expect("parameter id");
        let group = DhGroup::from_parameter_id(id).expect("standardized group");
        // OpenSSL strips leading zeros from the secret; PACE keeps the length of p.
        let peer = strip(&decode(peer)).to_vec();
        let mut expected = vec![0u8; group.len() - strip(&decode(secret)).len()];
        expected.extend(strip(&decode(secret)));
        let shared = group.agree(&peer, strip(&decode(private))).expect("DH");
        assert_eq!(*shared, expected, "group {id}");
        seen.push(id);
    }
    assert_eq!(seen, [0, 1, 2]);
}
