#!/bin/sh
# Generates the DER test certificates in this directory with OpenSSL >= 3.2.
# Each as4_bad_<rule>.der differs from as4_ok.der in exactly one rule.
# Keys are fresh on every run; the tests depend only on structure, never on key bytes.
set -eu
cd "$(dirname "$0")"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

ec() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:"$1" -out "$2" 2>/dev/null; }

# Issuing Sub-CA on brainpoolP256r1 (TR-03116-3 Tab. 5: ecdsa-with-SHA256 on P256r1).
ec brainpoolP256r1 "$T/ca.key"
openssl req -x509 -new -key "$T/ca.key" -subj "/CN=Example.SubCA/O=SM-PKI-DE/C=DE" -days 3650 \
  -sha256 -out "$T/ca.pem" 2>/dev/null

# RSA CA for the TR-02102-2 fixtures.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$T/rsaca.key" 2>/dev/null
openssl req -x509 -new -key "$T/rsaca.key" -subj "/CN=Example RSA CA" -days 3650 -sha256 \
  -out "$T/rsaca.pem" 2>/dev/null

SUBJ="/CN=Example.EMT.MAK/O=SM-PKI-DE/OU=9900000000003/C=DE/serialNumber=1"

# The SM-PKI CTLS(EMT) extension set (TR-03109-4 Annex A, CP A.7.1, RzÜ AS4 §5.2).
ext() {
  ku=${KU:-"critical, digitalSignature"}
  bc=${BC:-"critical, CA:FALSE"}
  eku=${EKU:-"critical, serverAuth, clientAuth"}
  san=${SAN:-"URI:https://as4.example.de/msh, DNS:as4.example.de"}
  cp=${CP:-"1.3.6.1.4.1.99999.1"}
  cat <<EOF
[v3]
authorityKeyIdentifier = keyid
subjectKeyIdentifier = hash
keyUsage = $ku
certificatePolicies = $cp
subjectAltName = $san
issuerAltName = URI:https://ca.example.de
basicConstraints = $bc
extendedKeyUsage = $eku
crlDistributionPoints = URI:http://crl.example.de/sub.crl
${EXTRA:-}
EOF
}

# leaf <out> [key-curve] [days] [subject] [extra x509 args...]
# Variants with VAR=... run in a subshell: POSIX sh keeps assignments made before a function call.
leaf() {
  out=$1; curve=${2:-brainpoolP256r1}; days=${3:-730}; subj=${4:-$SUBJ}
  shift 4 2>/dev/null || shift $#
  case "$curve" in
    explicit) openssl ecparam -name brainpoolP256r1 -param_enc explicit -genkey -noout -out "$T/leaf.key" ;;
    *) ec "$curve" "$T/leaf.key" ;;
  esac
  ext > "$T/ext.cnf"
  openssl req -new -key "$T/leaf.key" -subj "$subj" -out "$T/leaf.csr" 2>/dev/null
  openssl x509 -req -in "$T/leaf.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -days "$days" -sha256 \
    -extfile "$T/ext.cnf" -extensions v3 -outform DER -out "$out" "$@" 2>/dev/null
  echo "$out"
}

leaf as4_ok.der
leaf as4_bad_p256.der prime256v1
leaf as4_bad_secp256k1.der secp256k1
leaf as4_bad_explicit_params.der explicit
(SAN="URI:https://as4.example.de/msh, DNS:*.example.de" leaf as4_bad_wildcard.der)
(SAN="URI:https://*.example.de/msh, DNS:as4.example.de" leaf as4_bad_wildcard_uri.der)
(SAN="URI:https://as4.example.de/msh, URI:https://as4b.example.de/msh, DNS:as4.example.de" leaf as4_bad_two_uris.der)
(SAN="DNS:as4.example.de" leaf as4_bad_no_uri.der)
(KU="digitalSignature" leaf as4_bad_ku_not_critical.der)
(KU="critical, keyAgreement" leaf as4_bad_ku_no_ds.der)
(BC="critical, CA:TRUE" leaf as4_bad_ca_true.der)
(EKU="critical, serverAuth" leaf as4_bad_no_client_auth.der)
(EXTRA="authorityInfoAccess = OCSP;URI:http://ocsp.example.de" leaf as4_bad_aia_extra.der)
(CP="critical, 1.3.6.1.4.1.99999.1" leaf as4_bad_cp_critical.der)
leaf as4_bad_test_pki.der brainpoolP256r1 730 "/CN=Example.EMT.MAK/O=SM-Test-PKI-DE/OU=9900000000003/C=DE/serialNumber=1"
leaf as4_bad_two_ou.der brainpoolP256r1 730 "/CN=Example.EMT.MAK/O=SM-PKI-DE/OU=9900000000003/OU=9900000000004/C=DE/serialNumber=1"
leaf as4_bad_no_ou.der brainpoolP256r1 730 "/CN=Example.EMT.MAK/O=SM-PKI-DE/C=DE/serialNumber=1"
leaf as4_bad_cn_not_mak.der brainpoolP256r1 730 "/CN=Example.EMT/O=SM-PKI-DE/OU=9900000000003/C=DE/serialNumber=1"
leaf as4_bad_validity_1000d.der brainpoolP256r1 1000
leaf as4_bad_serial_21.der brainpoolP256r1 730 "$SUBJ" -set_serial 0x7f0102030405060708090a0b0c0d0e0f1011121314

# ecdsa-with-SHA512 is not in TR-03116-3 Tab. 5.
ec brainpoolP256r1 "$T/leaf.key"
ext > "$T/ext.cnf"
openssl req -new -key "$T/leaf.key" -subj "$SUBJ" -out "$T/leaf.csr" 2>/dev/null
openssl x509 -req -in "$T/leaf.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -days 730 -sha512 \
  -extfile "$T/ext.cnf" -extensions v3 -outform DER -out as4_bad_sha512_sig.der 2>/dev/null
echo as4_bad_sha512_sig.der

# TR-02102-2: RSA-2048 with PKCS#1 v1.5 (key and signature findings), RSA-3072 with PSS (clean).
printf '[v3]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:plant.example\n' > "$T/rsa.cnf"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/r.key" 2>/dev/null
openssl req -new -key "$T/r.key" -subj "/CN=plant.example" -out "$T/r.csr" 2>/dev/null
openssl x509 -req -in "$T/r.csr" -CA "$T/rsaca.pem" -CAkey "$T/rsaca.key" -days 365 -sha256 \
  -extfile "$T/rsa.cnf" -extensions v3 -outform DER -out tr02102_rsa2048_pkcs1.der 2>/dev/null
echo tr02102_rsa2048_pkcs1.der
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$T/r.key" 2>/dev/null
openssl req -new -key "$T/r.key" -subj "/CN=plant.example" -out "$T/r.csr" 2>/dev/null
openssl x509 -req -in "$T/r.csr" -CA "$T/rsaca.pem" -CAkey "$T/rsaca.key" -days 365 -sha256 \
  -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
  -extfile "$T/rsa.cnf" -extensions v3 -outform DER -out tr02102_rsa3072_pss.der 2>/dev/null
echo tr02102_rsa3072_pss.der

# RSASSA-PSS with SHA-256 but MGF1-SHA1 and a 20-byte salt: not the consistent RFC 8446 form.
openssl x509 -req -in "$T/r.csr" -CA "$T/rsaca.pem" -CAkey "$T/rsaca.key" -days 365 -sha256 \
  -sigopt rsa_padding_mode:pss -sigopt rsa_mgf1_md:sha1 -sigopt rsa_pss_saltlen:20 \
  -extfile "$T/rsa.cnf" -extensions v3 -outform DER -out tr02102_pss_mgf1_sha1.der 2>/dev/null
echo tr02102_pss_mgf1_sha1.der
