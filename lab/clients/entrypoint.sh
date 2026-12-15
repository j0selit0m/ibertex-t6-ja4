#!/usr/bin/env bash
set -euo pipefail

# Configurar ruta por defecto a través de fw-ibertex (red aislada)
if [ -n "${GW_IP:-}" ]; then
  ip route replace default via "$GW_IP"
fi

# Instalar la CA interna de Ibertex en el almacén de confianza del sistema
if [ -f /usr/local/share/ca-certificates/ibertex-ca.crt ]; then
  update-ca-certificates >/dev/null 2>&1 || true
fi

exec sleep infinity
