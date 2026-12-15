#!/bin/sh
# Regenerates the test-only PKI used by idmefv2client_test.py, in this directory.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
days=36500
org='/O=IDMEFv2 connectors test'

ca() { # name, common name
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$tmp/$1.key" -out "$1.pem" -days $days -subj "$org/CN=$2" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
}

leaf() { # name, issuer, subject, extended key usage, subject alternative names (optional)
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$1.key" -out "$tmp/$1.csr" -subj "$3"
    echo "extendedKeyUsage=$4" > "$tmp/$1.ext"
    if [ -n "${5:-}" ]; then echo "subjectAltName=$5" >> "$tmp/$1.ext"; fi
    openssl x509 -req -in "$tmp/$1.csr" -CA "$2.pem" -CAkey "$tmp/$2.key" \
        -CAcreateserial -CAserial "$tmp/$2.srl" -days $days -extfile "$tmp/$1.ext" -out "$1.pem"
}

ca ca 'Test CA'
leaf server ca "$org" serverAuth 'DNS:localhost, IP:127.0.0.1'
leaf wildcard ca "$org" serverAuth 'DNS:*.lo.localhost'
leaf cnonly ca "$org/CN=localhost" serverAuth
leaf client ca "$org" clientAuth 'DNS:connector.localhost'
openssl pkey -in client.key -out client.encrypted.key -aes256 -passout pass:test-only
ca other-ca 'Other test CA'
leaf other-server other-ca "$org" serverAuth 'DNS:localhost, IP:127.0.0.1'
