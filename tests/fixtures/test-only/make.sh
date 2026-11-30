#!/bin/sh
# TEST-ONLY. Regenerates the certificates the integration tests use for the stand-in verifier.
# Nothing outside tests/ may trust these files; tests/test_only_guard.rs checks that.
set -eu
cd "$(dirname "$0")"
days=36500
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days $days \
  -subj "/CN=pam_swiyu TEST-ONLY CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl req -x509 -newkey rsa:2048 -nodes -keyout rogue-ca.key -out rogue-ca.pem -days $days \
  -subj "/CN=pam_swiyu TEST-ONLY rogue CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days $days -extfile server.ext
openssl req -newkey rsa:2048 -nodes -keyout rogue-server.key -out rogue-server.csr -subj "/CN=localhost"
openssl x509 -req -in rogue-server.csr -CA rogue-ca.pem -CAkey rogue-ca.key -CAcreateserial -out rogue-server.pem -days $days -extfile server.ext
openssl pkcs12 -export -inkey server.key -in server.pem -out server.p12 -passout pass:test-only
openssl pkcs12 -export -inkey rogue-server.key -in rogue-server.pem -out rogue-server.p12 -passout pass:test-only
rm -f server.csr rogue-server.csr server.ext ca.srl rogue-ca.srl ca.key rogue-ca.key
