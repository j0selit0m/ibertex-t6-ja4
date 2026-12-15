#!/usr/bin/env bash
# Genera la PKI del laboratorio Ibertex (idempotente):
#   1) CA corporativa de Ibertex Logística (ibertex-ca.crt)
#   2) Certificado TLS para DMZ/CPD (web.ibertex.local, sede1.ibertex.local, h3.ibertex.local)
#   3) Certificado AUTOFIRMADO independiente para ext.untrusted.local (correlación JA4 + JA4X)
set -euo pipefail

OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/out"
mkdir -p "$OUT_DIR"

if [ -f "$OUT_DIR/ibertex-ca.crt" ] && [ -f "$OUT_DIR/web.ibertex.local.crt" ] && [ -f "$OUT_DIR/ext.untrusted.local.crt" ] && [ -f "$OUT_DIR/ech.untrusted.local.crt" ]; then
  echo "[PKI] Certificados ya presentes en $OUT_DIR (omitiendo regeneración)."
  exit 0
fi

echo "[PKI] Generando CA corporativa de Ibertex Logística..."
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$OUT_DIR/ibertex-ca.key" \
  -out "$OUT_DIR/ibertex-ca.crt" \
  -subj "/C=ES/ST=Sevilla/L=Sevilla/O=Ibertex Logistica/OU=Seguridad Redes/CN=Ibertex Internal Root CA" \
  2>/dev/null

echo "[PKI] Generando certificado TLS para DMZ (Apache HTTPS / Caddy HTTP3)..."
cat > "$OUT_DIR/web.ext" <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = web.ibertex.local
DNS.2 = sede1.ibertex.local
DNS.3 = h3.ibertex.local
IP.1 = 192.168.20.10
IP.2 = 192.168.20.12
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/web.ibertex.local.key" \
  -out "$OUT_DIR/web.ibertex.local.csr" \
  -subj "/C=ES/ST=Sevilla/L=Sevilla/O=Ibertex Logistica/OU=CPD DMZ/CN=web.ibertex.local" \
  2>/dev/null

openssl x509 -req -in "$OUT_DIR/web.ibertex.local.csr" \
  -CA "$OUT_DIR/ibertex-ca.crt" -CAkey "$OUT_DIR/ibertex-ca.key" -CAcreateserial \
  -out "$OUT_DIR/web.ibertex.local.crt" -days 365 -extfile "$OUT_DIR/web.ext" \
  2>/dev/null

if [ ! -f "$OUT_DIR/ext.untrusted.local.crt" ]; then
  echo "[PKI] Generando certificado AUTOFIRMADO para servidor externo (ext.untrusted.local)..."
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$OUT_DIR/ext.untrusted.local.key" \
    -out "$OUT_DIR/ext.untrusted.local.crt" \
    -subj "/C=XX/O=UntrustedLab/OU=External/CN=ext.untrusted.local" \
    -addext "subjectAltName=DNS:ext.untrusted.local,IP:203.0.113.10" \
    2>/dev/null
fi

if [ ! -f "$OUT_DIR/ech.untrusted.local.crt" ]; then
  echo "[PKI] Generando certificado para servidor externo ECH (cover.iber-cdn.local / c2-ech.untrusted.local)..."
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$OUT_DIR/ech.untrusted.local.key" \
    -out "$OUT_DIR/ech.untrusted.local.crt" \
    -subj "/C=XX/O=UntrustedLab/OU=ECH/CN=cover.iber-cdn.local" \
    -addext "subjectAltName=DNS:cover.iber-cdn.local,DNS:c2-ech.untrusted.local,DNS:ech.untrusted.local,IP:203.0.113.20" \
    2>/dev/null
fi

rm -f "$OUT_DIR/web.ibertex.local.csr" "$OUT_DIR/web.ext" "$OUT_DIR/ibertex-ca.srl"
chmod 644 "$OUT_DIR"/*.crt 2>/dev/null || true
chmod 600 "$OUT_DIR"/*.key 2>/dev/null || true

echo "[PKI] Certificados generados correctamente en $OUT_DIR"
