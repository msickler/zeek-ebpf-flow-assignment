#!/bin/sh
# Author: Arnav Batra (packet layouts and addressing follow Matthew Sickler's gen_pcap.py).
# Copied from bench/gen/certs/make_certs.sh on the team repo's jyotsna/cost-aware-flow-assignment branch (originally arnav/gen/certs/make_certs.sh).
# Regenerates the TLS template chain: a throwaway root signs an intermediate, which signs the www.example.com leaf.
# Only the DERs of the leaf and intermediate are committed (they are what the server sends); keys and the root are
# discarded, so validate-certs always fails the chain the way an untrusted real-world chain fails. The leaf serial is a
# fixed 16 bytes starting 0x40 so gen/x509.py can patch it per flow without changing any length. Keys are random, so
# rerunning changes the DERs; the committed ones are what every pcap uses.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dates="-not_before 20250101000000Z -not_after 20450101000000Z"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/root.key" -out "$work/root.pem" $dates \
    -subj "/O=Example Trust/CN=Example Root CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -new -newkey rsa:2048 -nodes -keyout "$work/inter.key" -out "$work/inter.csr" \
    -subj "/O=Example Trust/CN=Example Issuing CA R1"
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$work/inter.ext"
openssl x509 -req -in "$work/inter.csr" -CA "$work/root.pem" -CAkey "$work/root.key" $dates \
    -set_serial 0x2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a -extfile "$work/inter.ext" -outform DER -out intermediate.der

openssl x509 -in intermediate.der -inform DER -out "$work/inter.pem"
openssl req -new -newkey rsa:2048 -nodes -keyout "$work/leaf.key" -out "$work/leaf.csr" \
    -subj "/C=US/O=Example Inc/CN=www.example.com"
printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" "subjectAltName=DNS:www.example.com,DNS:example.com,DNS:api.example.com,DNS:cdn.example.com" \
    "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" "certificatePolicies=2.23.140.1.2.2" \
    "authorityInfoAccess=OCSP;URI:http://ocsp.example.com,caIssuers;URI:http://crt.example.com/issuing-r1.crt" \
    "crlDistributionPoints=URI:http://crl.example.com/issuing-r1.crl" \
    > "$work/leaf.ext"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/inter.pem" -CAkey "$work/inter.key" $dates \
    -set_serial 0x40000000000000000000000000000000 -extfile "$work/leaf.ext" -outform DER -out leaf.der
