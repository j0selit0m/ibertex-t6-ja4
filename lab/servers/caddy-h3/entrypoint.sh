#!/usr/bin/env bash
set -euo pipefail

if [ -n "${GW_IP:-}" ]; then
  ip route replace default via "$GW_IP"
fi

echo "[caddy-h3] Arrancando Caddy HTTPS + HTTP/3 QUIC (TCP/UDP 443) en 192.168.20.12"
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
