#!/usr/bin/env bash
# Generates a throwaway CA and a shared peer certificate for the HA gossip
# mutual TLS used by this dev setup. Never use these files outside devenv.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$dir"
cd "$dir"

openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout ca.key -out ca.crt -subj "/CN=grafana-ha-devenv-ca"

openssl req -newkey rsa:2048 -nodes \
  -keyout peer.key -out peer.csr -subj "/CN=grafana-ha"

cat > peer.ext <<EOF
subjectAltName = DNS:grafana-ha
extendedKeyUsage = serverAuth, clientAuth
EOF

openssl x509 -req -in peer.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 30 -out peer.crt -extfile peer.ext

rm -f peer.csr peer.ext ca.srl
chmod 644 ca.crt peer.crt peer.key
