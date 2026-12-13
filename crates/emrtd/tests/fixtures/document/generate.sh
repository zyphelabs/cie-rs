#!/usr/bin/env bash
# Regenerates the fixtures for verifying a whole document read: an EF.SOD that covers DG1, DG2
# (those of ../verify) and a DG15, with the Active Authentication signature of that DG15 over a
# challenge. The ../verify fixtures sign DG1 and DG2 only, so Active Authentication can never
# pass a full verification with them. Needs openssl 3 and python3. Output is committed; keys
# change on every run.
set -euo pipefail
cd "$(dirname "$0")"
rm -f ./*.der ./*.bin ./*.hex ./*.pem ./*.srl ./*.cnf

rsa() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null; }

# DG15: the Active Authentication public key.
rsa aa.key.pem
openssl pkey -in aa.key.pem -pubout -outform DER -out spki.der
python3 - <<'PY'
spki = open("spki.der", "rb").read()
n = len(spki)
open("dg15.bin", "wb").write(bytes([0x6F, 0x82, n >> 8, n & 0xFF]) + spki)
PY

# Active Authentication: ISO/IEC 9796-2 scheme 1 with partial recovery, SHA-1 and the one-byte
# trailer BC, the form most RSA documents use.
CHALLENGE=a1b2c3d4e5f60718
echo -n "$CHALLENGE" > aa.challenge.hex
python3 - "$CHALLENGE" <<'PY'
import hashlib, re, subprocess, sys
text = subprocess.run(["openssl", "pkey", "-in", "aa.key.pem", "-text", "-noout"],
                      capture_output=True, text=True, check=True).stdout
def field(name):
    body = re.search(name + r":\n((?:\s+[0-9a-f:]+\n)+)", text).group(1)
    return int(re.sub(r"[\s:]", "", body), 16)
n, d = field("modulus"), field("privateExponent")
k = (n.bit_length() + 7) // 8
m2 = bytes.fromhex(sys.argv[1])
m1 = (hashlib.sha256(b"nonce").digest() * 8)[: k - 20 - 2]
f = b"\x6A" + m1 + hashlib.sha1(m1 + m2).digest() + b"\xBC"
assert len(f) == k
open("aa.signature.bin", "wb").write(pow(int.from_bytes(f, "big"), d, n).to_bytes(k, "big"))
PY

h1=$(openssl dgst -sha256 -r ../verify/dg1.bin | cut -d' ' -f1)
h2=$(openssl dgst -sha256 -r ../verify/dg2.bin | cut -d' ' -f1)
h15=$(openssl dgst -sha256 -r dg15.bin | cut -d' ' -f1)
cat > lds.cnf <<CNF
asn1 = SEQUENCE:lds
[lds]
version = INTEGER:0
alg = SEQUENCE:alg
hashes = SEQUENCE:hashes
[alg]
oid = OID:2.16.840.1.101.3.4.2.1
[hashes]
dg1 = SEQUENCE:dg1
dg2 = SEQUENCE:dg2
dg15 = SEQUENCE:dg15
[dg1]
n = INTEGER:1
h = FORMAT:HEX,OCTETSTRING:$h1
[dg2]
n = INTEGER:2
h = FORMAT:HEX,OCTETSTRING:$h2
[dg15]
n = INTEGER:15
h = FORMAT:HEX,OCTETSTRING:$h15
CNF
openssl asn1parse -genconf lds.cnf -noout -out lds.der

rsa csca.key.pem
openssl req -new -x509 -key csca.key.pem -sha256 -days 3650 -subj "/C=UT/O=Utopia/CN=CSCA document" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out csca.pem
rsa ds.key.pem
openssl req -new -key ds.key.pem -subj "/C=UT/O=Utopia/CN=DS document" -out ds.csr.pem
printf 'keyUsage=critical,digitalSignature\n' > ext.cnf
openssl x509 -req -in ds.csr.pem -CA csca.pem -CAkey csca.key.pem -CAcreateserial -sha256 \
  -days 1000 -extfile ext.cnf -out ds.pem 2>/dev/null
openssl x509 -in csca.pem -outform DER -out csca.der
openssl cms -sign -in lds.der -binary -nodetach -nosmimecap -outform DER \
  -econtent_type 2.23.136.1.1.1 -md sha256 -signer ds.pem -inkey ds.key.pem -out cms.der
python3 - <<'PY'
cms = open("cms.der", "rb").read()
n = len(cms)
open("sod.bin", "wb").write(bytes([0x77, 0x82, n >> 8, n & 0xFF]) + cms)
PY

rm -f ./*.pem ./*.srl ./*.cnf cms.der lds.der spki.der
