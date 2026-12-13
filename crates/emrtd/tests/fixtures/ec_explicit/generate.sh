#!/usr/bin/env bash
# One key per standardized PACE curve, its public key in a SubjectPublicKeyInfo whose curve is
# spelled out as explicit ECParameters (as eMRTDs encode DG14 and DG15 keys), and the private
# scalar as hex. Run from this directory: ./generate.sh
set -euo pipefail
for curve in prime192v1 brainpoolP192r1 secp224r1 brainpoolP224r1 prime256v1 brainpoolP256r1 \
  brainpoolP320r1 secp384r1 brainpoolP384r1 brainpoolP512r1 secp521r1; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:"$curve" \
    -pkeyopt ec_param_enc:explicit -out key.pem 2>/dev/null
  openssl pkey -in key.pem -pubout -outform DER -out "$curve.spki.der"
  openssl pkey -in key.pem -text -noout \
    | sed -n '/^priv:/,/^pub:/p' | sed '1d;$d' | tr -d ' :\n' > "$curve.key.hex"
  rm -f key.pem
done
