#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 ROOT_CA.crt INTERMEDIATE_CA.crt SIGNER.crt"
  exit 2
fi
ROOT="$1"
INTERMEDIATE="$2"
SIGNER="$3"

for f in "$ROOT" "$INTERMEDIATE" "$SIGNER"; do
  [[ -f "$f" ]] || { echo "File not found: $f" >&2; exit 2; }
done

echo "== Root CA fingerprint =="
openssl x509 -in "$ROOT" -noout -subject -issuer -fingerprint -sha256

echo "== Intermediate CA fingerprint =="
openssl x509 -in "$INTERMEDIATE" -noout -subject -issuer -fingerprint -sha256

echo "== Signer fingerprint =="
openssl x509 -in "$SIGNER" -noout -subject -issuer -fingerprint -sha256

echo "== Chain validation =="
openssl verify -show_chain -CAfile "$ROOT" -untrusted "$INTERMEDIATE" "$SIGNER"
