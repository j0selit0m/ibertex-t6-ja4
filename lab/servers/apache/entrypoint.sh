#!/usr/bin/env bash
set -euo pipefail

if [ -n "${GW_IP:-}" ]; then
  ip route replace default via "$GW_IP"
fi

echo "[apache-tls] Arrancando Apache HTTPS (TLS 1.2/1.3 + HTTP/2) en 192.168.20.10:443"
exec apachectl -D FOREGROUND
