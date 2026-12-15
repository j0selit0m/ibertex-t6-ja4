#!/usr/bin/env bash
set -euo pipefail

mkdir -p /var/log/suricata

if [ ! -f /etc/suricata/rules/ibertex-ja4.rules ]; then
  echo "[suricata-sensor] ERROR: falta /etc/suricata/rules/ibertex-ja4.rules (ejecuta 'make rules')."
  exit 1
fi

echo "[suricata-sensor] Esperando a que la interfaz span0 esté UP en fw-ibertex..."
for _ in $(seq 1 30); do
  if ip link show span0 2>/dev/null | grep -q "UP"; then
    break
  fi
  sleep 1
done

if ! ip link show span0 >/dev/null 2>&1; then
  echo "[suricata-sensor] ERROR: span0 no disponible."
  exit 1
fi

CONF_FILE="/opt/ibertex-suricata/suricata.yaml"

echo "[suricata-sensor] Validando configuración con suricata -T..."
suricata -T -c "$CONF_FILE" -l /var/log/suricata

echo "[suricata-sensor] Iniciando Suricata 8 sobre span0..."
exec suricata -c "$CONF_FILE" -i span0 -k none -l /var/log/suricata
