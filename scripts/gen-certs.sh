#!/usr/bin/env bash
# Genera una CA de desarrollo y certificados por dominio firmados por ella.
# Crea certs/ca.crt (para clientes) y certs/<dominio>.crt|.key (para el proxy).
set -euo pipefail

CERTS_DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
DOMAINS=("app.local" "api.local" "ws.local" "grpc.local" "default")

mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

# CA de desarrollo (los clientes confían en este cert).
if [[ ! -f ca.crt ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout ca.key -out ca.crt \
    -subj "/CN=pingora-dev-ca" \
    -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
  echo "generada CA de desarrollo: $CERTS_DIR/ca.crt"
fi

for domain in "${DOMAINS[@]}"; do
  cn="$domain"
  [[ "$domain" == "default" ]] && cn="proxy.local"
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$domain.key" -out "$domain.csr" \
    -subj "/CN=$cn" 2>/dev/null
  openssl x509 -req -in "$domain.csr" \
    -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
    -out "$domain.crt" \
    -extfile <(printf "subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE" "$cn") 2>/dev/null
  rm -f "$domain.csr"
  echo "generado $CERTS_DIR/$domain.{crt,key} (CN=$cn, firmado por la CA)"
done