#!/usr/bin/env bash
# Verifica la topología Ibertex, el aislamiento de red, el filtrado iptables (P7)
# y el funcionamiento del puerto espejo virtual span0.
set -euo pipefail

PASS=0
FAIL=0

check_ok() {
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  [OK]    $desc"
    PASS=$((PASS + 1))
  else
    echo "  [FALLO] $desc"
    FAIL=$((FAIL + 1))
  fi
}

check_blocked() {
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  [FALLO] $desc (debería estar bloqueado por iptables)"
    FAIL=$((FAIL + 1))
  else
    echo "  [OK]    $desc (bloqueado correctamente por FORWARD DROP)"
    PASS=$((PASS + 1))
  fi
}

echo "=== Verificación del escenario Ibertex (P7 + SPAN) ==="

check_ok "Sede Central (192.168.50.10) -> Apache DMZ (HTTPS válido con CA Ibertex)" \
  docker compose exec -T clients-sede curl -fsS https://web.ibertex.local

check_ok "Sede Central (192.168.50.10) -> Caddy DMZ (HTTPS/HTTP3 endpoint alcanzable)" \
  docker compose exec -T clients-sede curl -fsS https://h3.ibertex.local

check_ok "Delegación (192.168.70.10) -> Apache DMZ (HTTPS válido con CA Ibertex)" \
  docker compose exec -T clients-deleg curl -fsS https://web.ibertex.local

check_ok "Intruso Sede (192.168.50.99) -> Exterior sim. (HTTPS cert autofirmado vía PAT)" \
  docker compose exec -T intruso curl -fsSk https://ext.untrusted.local

check_ok "Intruso Sede (192.168.50.99) -> Exterior ECH (TLS 1.3 ECH vía PAT)" \
  docker compose exec -T intruso /usr/local/bin/ech-client --url https://203.0.113.20/ --sni c2-ech.untrusted.local

check_blocked "Sede Central (192.168.50.10) -X-> Delegación (192.168.70.10)" \
  docker compose exec -T clients-sede ping -c 1 -W 1 192.168.70.10

check_ok "Interfaz espejo span0 activa en fw-ibertex" \
  docker compose exec -T fw-ibertex ip link show span0

check_ok "Sensor Zeek (FoxIO JA4) activo" \
  docker compose exec -T zeek-sensor pgrep -x zeek

check_ok "Sensor Suricata 8 (JA4) activo" \
  bash -c 'for _ in $(seq 1 10); do docker compose exec -T suricata-sensor pgrep -f "suricata -c" >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'

echo ""
echo "Resultado: $PASS comprobaciones OK, $FAIL fallos."
[ "$FAIL" -eq 0 ]
