#!/usr/bin/env bash
# Regenerates the Passive/Active Authentication fixtures with OpenSSL, so the verifier is tested
# against an implementation it shares no code with. Needs openssl 3 and python3. Output is
# committed; rerun only to add a case (keys and signatures change on every run).
set -euo pipefail
cd "$(dirname "$0")"
rm -f ./*.der ./*.bin ./*.hex ./*.pem ./*.srl ./*.cnf

# --- data groups ---------------------------------------------------------------------------
python3 - <<'PY'
import hashlib, os
def tlv(tag, body):
    n = len(body)
    l = bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF]))
    return bytes([tag]) + l + body
mrz = b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10"
open("dg1.bin", "wb").write(tlv(0x61, bytes([0x5F, 0x1F, len(mrz)]) + mrz))
open("dg2.bin", "wb").write(tlv(0x75, hashlib.sha256(b"portrait").digest() * 40))
PY

lds_security_object() { # $1 = digest name, $2 = digest OID, $3 = output
  local h1 h2
  h1=$(openssl dgst "-$1" -r dg1.bin | cut -d' ' -f1)
  h2=$(openssl dgst "-$1" -r dg2.bin | cut -d' ' -f1)
  cat > lds.cnf <<CNF
asn1 = SEQUENCE:lds
[lds]
version = INTEGER:0
alg = SEQUENCE:alg
hashes = SEQUENCE:hashes
[alg]
oid = OID:$2
[hashes]
dg1 = SEQUENCE:dg1
dg2 = SEQUENCE:dg2
[dg1]
n = INTEGER:1
h = FORMAT:HEX,OCTETSTRING:$h1
[dg2]
n = INTEGER:2
h = FORMAT:HEX,OCTETSTRING:$h2
CNF
  openssl asn1parse -genconf lds.cnf -noout -out "$3"
}

chain() { # $1 = name, $2.. = genpkey args for the CSCA; DS args follow after "--"
  local name=$1; shift
  local csca=() ds=()
  while [ "$1" != "--" ]; do csca+=("$1"); shift; done; shift
  ds=("$@")
  openssl genpkey "${csca[@]}" -out "$name.csca.key.pem" 2>/dev/null
  openssl req -new -x509 -key "$name.csca.key.pem" -sha256 -days 3650 \
    -subj "/C=UT/O=Utopia/CN=CSCA $name" -out "$name.csca.pem" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
  openssl genpkey "${ds[@]}" -out "$name.ds.key.pem" 2>/dev/null
  openssl req -new -key "$name.ds.key.pem" -subj "/C=UT/O=Utopia/CN=DS $name" -out "$name.ds.csr.pem"
  printf 'keyUsage=critical,digitalSignature\n' > ext.cnf
  openssl x509 -req -in "$name.ds.csr.pem" -CA "$name.csca.pem" -CAkey "$name.csca.key.pem" \
    -CAcreateserial -sha256 -days 1000 -extfile ext.cnf -out "$name.ds.pem" 2>/dev/null
  openssl x509 -in "$name.csca.pem" -outform DER -out "$name.csca.der"
}

sod() { # $1 = name, $2 = digest, extra cms args follow
  local name=$1 md=$2; shift 2
  openssl cms -sign -in "$name.lds.der" -binary -nodetach -nosmimecap -outform DER \
    -econtent_type 2.23.136.1.1.1 -md "$md" -signer "$name.ds.pem" -inkey "$name.ds.key.pem" \
    "$@" -out "$name.cms.der"
  python3 - "$name" <<'PY'
import sys
name = sys.argv[1]
cms = open(f"{name}.cms.der", "rb").read()
n = len(cms)
open(f"{name}.sod.bin", "wb").write(bytes([0x77, 0x82, n >> 8, n & 0xFF]) + cms)
PY
}

# RSA-2048, PKCS#1 v1.5, SHA-256
chain rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -algorithm RSA -pkeyopt rsa_keygen_bits:2048
lds_security_object sha256 2.16.840.1.101.3.4.2.1 rsa.lds.der
sod rsa sha256

# RSASSA-PSS signer info, SHA-512 data group hashes
chain pss -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -algorithm RSA -pkeyopt rsa_keygen_bits:2048
lds_security_object sha512 2.16.840.1.101.3.4.2.3 pss.lds.der
sod pss sha512 -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:64

# ECDSA with explicit brainpool parameters, the way most European documents are issued
chain ecdsa -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP384r1 -pkeyopt ec_param_enc:explicit \
  -- -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1 -pkeyopt ec_param_enc:explicit
lds_security_object sha256 2.16.840.1.101.3.4.2.1 ecdsa.lds.der
sod ecdsa sha256

# --- Active Authentication -------------------------------------------------------------------
CHALLENGE=f173589974bf40c6
echo -n "$CHALLENGE" > aa.challenge.hex
dg15() { # $1 = key pem, $2 = out
  openssl pkey -in "$1" -pubout -outform DER -out spki.tmp.der
  python3 - "$2" <<'PY'
import sys
spki = open("spki.tmp.der", "rb").read()
n = len(spki)
l = bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF]))
open(sys.argv[1], "wb").write(bytes([0x6F]) + l + spki)
PY
  rm spki.tmp.der
}

# RSA, ISO/IEC 9796-2 scheme 1 with partial recovery, SHA-256 (trailer 34CC)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out aa.rsa.key.pem 2>/dev/null
dg15 aa.rsa.key.pem aa.rsa.dg15.bin
python3 - "$CHALLENGE" <<'PY'
import hashlib, re, subprocess, sys
text = subprocess.run(["openssl", "pkey", "-in", "aa.rsa.key.pem", "-text", "-noout"],
                      capture_output=True, text=True, check=True).stdout
def field(name):
    body = re.search(name + r":\n((?:\s+[0-9a-f:]+\n)+)", text).group(1)
    return int(re.sub(r"[\s:]", "", body), 16)
n, d = field("modulus"), field("privateExponent")
k = (n.bit_length() + 7) // 8
m2 = bytes.fromhex(sys.argv[1])
trailer = bytes([0x34, 0xCC])
m1 = hashlib.sha256(b"nonce").digest() * 8
m1 = m1[: k - 32 - len(trailer) - 1]
f = b"\x6A" + m1 + hashlib.sha256(m1 + m2).digest() + trailer
assert len(f) == k
open("aa.rsa.signature.bin", "wb").write(pow(int.from_bytes(f, "big"), d, n).to_bytes(k, "big"))
PY

# ECDSA on brainpoolP256r1, plain r||s, SHA-256
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1 -pkeyopt ec_param_enc:explicit \
  -out aa.ecdsa.key.pem 2>/dev/null
dg15 aa.ecdsa.key.pem aa.ecdsa.dg15.bin
python3 - "$CHALLENGE" <<'PY'
import subprocess, sys
open("challenge.tmp", "wb").write(bytes.fromhex(sys.argv[1]))
der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", "aa.ecdsa.key.pem", "challenge.tmp"],
                     capture_output=True, check=True).stdout
def integer(buf, at):
    assert buf[at] == 0x02
    n = buf[at + 1]
    return int.from_bytes(buf[at + 2 : at + 2 + n], "big"), at + 2 + n
at = 2 if der[1] < 0x80 else 3
r, at = integer(der, at)
s, _ = integer(der, at)
open("aa.ecdsa.signature.bin", "wb").write(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
PY

rm -f ./*.pem ./*.srl ./*.cnf ./*.cms.der ./*.lds.der ./*.tmp
ls -la
