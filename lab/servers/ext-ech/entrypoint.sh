#!/usr/bin/env bash
set -euo pipefail

if [ -n "${GW_IP:-}" ]; then
  ip route replace default via "$GW_IP"
fi

exec /usr/local/bin/ext-ech
