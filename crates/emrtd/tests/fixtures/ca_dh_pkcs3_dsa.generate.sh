#!/usr/bin/env bash
# A Chip Authentication key shaped like the Italian CIE's: PKCS #3 `dhKeyAgreement` parameters
# (p, g, privateValueLength 224) on a 2048-bit prime that is not safe — p − 1 has a 224-bit
# prime factor q, which the SubjectPublicKeyInfo does not carry. Writes
# ca_dh_pkcs3_dsa.spki.der and the private exponent as ca_dh_pkcs3_dsa.key.hex.
# Run from this directory: ./ca_dh_pkcs3_dsa.generate.sh
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl genpkey -genparam -algorithm DHX -pkeyopt dh_paramgen_prime_len:2048 \
  -pkeyopt dh_paramgen_subprime_len:224 -out "$work/params.pem"
openssl genpkey -paramfile "$work/params.pem" -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -text -noout > "$work/key.txt"
# The indented hex lines under a heading such as `P:`.
field() {
  awk -v heading="$1:" '/^[^ ]/ { inside = ($1 == heading) } /^ / && inside' "$work/key.txt" \
    | tr -d ' :\n'
}
cat > "$work/spki.conf" <<CONF
asn1=SEQUENCE:spki
[spki]
algorithm=SEQUENCE:algorithm
key=BITWRAP,INTEGER:0x$(field public-key)
[algorithm]
oid=OID:dhKeyAgreement
parameters=SEQUENCE:parameters
[parameters]
p=INTEGER:0x$(field P)
g=INTEGER:0x$(field G)
l=INTEGER:224
CONF
openssl asn1parse -genconf "$work/spki.conf" -out ca_dh_pkcs3_dsa.spki.der -noout
field private-key > ca_dh_pkcs3_dsa.key.hex
