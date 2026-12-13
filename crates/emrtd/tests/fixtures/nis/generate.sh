#!/usr/bin/env bash
# Regenerates the NIS fixtures with OpenSSL: the three files of the CIE's IAS application, an
# EF.SOD over them signed through a CSCA -> Document Signer chain, and an Internal Authentication
# signature. Needs openssl 3 and python3. Output is committed; keys change on every run.
set -euo pipefail
cd "$(dirname "$0")"
rm -f ./*.der ./*.bin ./*.hex ./*.pem ./*.srl ./*.cnf

# EF.ID_Servizi: the 12 ASCII digits of the NIS.
printf '123456789012' > id_servizi.bin

# EF.Servizi_Int.Kpub: a PKCS#1 RSAPublicKey. The file is longer than the key on the card, so
# the fixture carries trailing filler that the hash in EF.SOD does not cover.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out kpub.key.pem 2>/dev/null
openssl rsa -in kpub.key.pem -RSAPublicKey_out -outform DER -out kpub.der 2>/dev/null
python3 -c 'import sys; open("kpub.bin", "wb").write(open("kpub.der", "rb").read() + bytes(16))'

# Internal Authentication: RSA PKCS#1 v1.5 type 1 over the bare challenge (MSE SET algorithm 02).
CHALLENGE=00112233445566778899aabbccddeeff
echo -n "$CHALLENGE" > challenge.hex
python3 -c "import sys; open('challenge.bin', 'wb').write(bytes.fromhex('$CHALLENGE'))"
openssl pkeyutl -sign -inkey kpub.key.pem -pkeyopt rsa_padding_mode:pkcs1 \
  -in challenge.bin -out signature.bin
rm challenge.bin

# The LDS security object. The CIE numbers its files A1 and A5 and encodes them as one-byte
# INTEGERs, which DER reads as -95 and -91.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out csca.key.pem 2>/dev/null
openssl req -new -x509 -key csca.key.pem -sha256 -days 3650 -subj "/C=IT/O=Utopia/CN=CSCA NIS" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out csca.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ds.key.pem 2>/dev/null
openssl req -new -key ds.key.pem -subj "/C=IT/O=Utopia/CN=DS NIS" -out ds.csr.pem
printf 'keyUsage=critical,digitalSignature\n' > ext.cnf
openssl x509 -req -in ds.csr.pem -CA csca.pem -CAkey csca.key.pem -CAcreateserial -sha256 \
  -days 1000 -extfile ext.cnf -out ds.pem 2>/dev/null
openssl x509 -in csca.pem -outform DER -out csca.der

make_sod() {
  local digest=$1 oid=$2 output=$3
  shift 3
  h1=$(openssl dgst -"$digest" -r id_servizi.bin | cut -d' ' -f1)
  h5=$(openssl dgst -"$digest" -r kpub.der | cut -d' ' -f1)
  cat > lds.cnf <<CNF
asn1 = SEQUENCE:lds
[lds]
version = INTEGER:0
alg = SEQUENCE:alg
hashes = SEQUENCE:hashes
[alg]
oid = OID:$oid
[hashes]
a1 = SEQUENCE:a1
a5 = SEQUENCE:a5
[a1]
n = INTEGER:-95
h = FORMAT:HEX,OCTETSTRING:$h1
[a5]
n = INTEGER:-91
h = FORMAT:HEX,OCTETSTRING:$h5
CNF
  openssl asn1parse -genconf lds.cnf -noout -out lds.der

  openssl cms -sign -in lds.der -binary -nodetach -nosmimecap -outform DER \
    -econtent_type 2.23.136.1.1.1 -md "$digest" -signer ds.pem -inkey ds.key.pem "$@" -out cms.der
  python3 - "$output" <<'PY'
import sys
cms = open("cms.der", "rb").read()
n = len(cms)
open(sys.argv[1], "wb").write(bytes([0x77, 0x82, n >> 8, n & 0xFF]) + cms)
PY
}

make_sod sha256 2.16.840.1.101.3.4.2.1 sod.bin
make_sod sha512 2.16.840.1.101.3.4.2.3 sod.pss.bin -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:64

# H(KPUB), as cie-nis-java-sdk reports it.
openssl dgst -sha256 -r kpub.der | cut -d' ' -f1 | tr -d '\n' > kpub.sha256.hex

rm -f ./*.pem ./*.srl ./*.cnf cms.der lds.der kpub.der
