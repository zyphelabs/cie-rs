# cie-rs

Read an Italian Carta d’Identità Elettronica (CIE 3.0) from Rust. Supply an ISO 7816
transport or use the optional PC/SC adapter. Reading works offline.

| Operation | Input | Result |
| --- | --- | --- |
| `read_with_can` | Six digits printed on the card | MRZ fields, optional portraits, original files and authentication results |
| `read_nis` | Fresh verifier challenge | Twelve-digit services identifier (NIS), signed files and chip response |
| `read_with_can_and_nis` | CAN and an independent NIS challenge | Both reads in one tap, with a separate NIS result |

**Treat all fields as unverified until you check the signatures.** This project does
not handle the PIN, sign documents or implement the CieID login service.

## Try a USB reader

Use a contactless PC/SC reader with extended APDU support. On Debian or Ubuntu,
install `pkg-config`, `libpcsclite-dev` and `pcscd` and make sure the PC/SC service is available.

```sh
cargo run --locked --example read --features pcsc
```

The example picks the first reader. Place the card on it, enter the CAN at the
hidden prompt and keep the card still. It reports the portrait count without
printing identity fields or saving files. The example performs a read only.

## Use from another project

For a sibling checkout, add the following dependency.

```toml
[dependencies]
cie = { package = "cie-rs", path = "../cie-rs" }
```

Implement `ApduTransport::transceive` on your NFC connection. Return the response
including SW1 and SW2. With the `pcsc` feature, `PcscTransport::new(&card)`
wraps a connected `pcsc::Card`. See [the complete example](examples/read.rs).

```rust
use cie::{ApduTransport, Cie, Error};

fn read(transport: &mut impl ApduTransport, can: &str) -> Result<(), Error> {
    let document = Cie::new(transport).read_with_can(can)?;
    let portraits = document.portraits()?;
    println!("Read {} portrait(s)", portraits.len());
    Ok(())
}
```

The reader expects an Italian TD1 MRZ. Names use the transliteration and truncation
of the printed MRZ. Dates retain their six-character representation. Portraits are
JPEG or JPEG 2000 bytes. Call `.without_portrait()` before reading to skip DG2.
The six-digit CAN can start with zero. Keep it as a string and avoid logging APDUs,
personal data, or the encoded read.

Use a fresh card connection for each operation. The default allows extended
commands for DH-2048 PACE and keeps file reads short. Set
`.reader_limits(max_response_length, false)` on short-only readers. A card that
requires extended commands will return an unsupported-protocol error.

## Verification

Enable the `verify` feature. Obtain trusted Country Signing CA certificates
independently and add the DER bytes to a `verify::TrustStore`. No anchors ship
as production defaults. The following example requires a chip signature over a
fresh challenge as well as issuer verification.

```rust
use cie::{ApduTransport, Cie, Error, document_challenge, verify};

fn check(transport: &mut impl ApduTransport, can: &str, trust: &verify::TrustStore)
    -> Result<bool, Error>
{
    let challenge = document_challenge()?;
    let document = Cie::new(transport)
        .active_authentication(challenge)
        .read_with_can(can)?;
    let report = verify::verify_document(&document.raw, Some(&challenge), trust);
    Ok(report.is_original())
}
```

- `is_authentic()` accepts successful passive authentication when optional checks
  were skipped. `is_original()` also requires successful Active Authentication.
  Some documents lack this capability. Inspect each check before applying policy.
- For NIS, generate a separate `nis_challenge()?`, call `read_nis(&challenge)`,
  then check `verify::verify_nis(&read.raw, &challenge, trust)?.is_authentic()`.
  A combined read does not cryptographically bind the NIS to the document.
- For remote verification, the verifier generates and retains each single-use
  challenge. Send the original `raw.encode()` bytes to it. Decode with
  `DocumentRead::decode` or `NisRead::decode` and verify against the saved challenge.
- Certificate dates are reported for the caller to evaluate. The caller manages
  trust anchors, revocation policy, document expiry and required data groups.

## Workspace

| Package | Purpose |
| --- | --- |
| [cie-rs](src/lib.rs) | High-level CIE reader, imported as `cie` |
| [cie-emrtd](crates/emrtd/src/lib.rs) | ICAO 9303 BAC, PACE, secure messaging, authentication, IAS NIS and optional verification |
| [cie-mrz](crates/mrz/src/lib.rs) | Standalone TD1, TD2, TD3 and visa MRZ validation |

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --all-features
cargo doc --locked --workspace --all-features --no-deps
```

The suite uses simulated chips, ICAO worked examples and OpenSSL vectors. The
private scalars and certificates in the test fixtures are synthetic test material.
The full feature set needs PC/SC development libraries. Tests require no physical reader.

See [Releasing](RELEASING.md) for changesets, the release PR and crates.io setup.

## Limitations

This extraction has not undergone an independent cryptographic audit. Generic
curve arithmetic and finite-field DH are variable-time. The PACE CAM proof is
not verified. Integrated Mapping is unsupported. Custom DH parameters are
disabled by default. Validate on the intended readers and card generations
before deployment.

## License

Copyright (c) 2026 Zyphe Inc

You may use the original code in all three crates under either the
[MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE),
at your option (`MIT OR Apache-2.0`).

See [third-party notices](THIRD_PARTY_NOTICES) for attribution and separate terms.
