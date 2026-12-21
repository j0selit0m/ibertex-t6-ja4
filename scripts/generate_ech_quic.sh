#!/usr/bin/env bash
# Genera tráfico QUIC/HTTP3 (Caddy), ECH real (Go 1.24) y prueba de evasión de cifrados
# capturando todo en el puerto espejo `span0` hacia `pcaps/ech_quic/`.
set -euo pipefail

mkdir -p pcaps/ech_quic

capture_flow() {
  local name="$1"
  shift
  local pcap_host="pcaps/ech_quic/${name}.pcap"
  local pcap_cont="/pcaps/ech_quic/${name}.pcap"

  echo ">>> Capturando ${name} -> ${pcap_host}"
  rm -f "$pcap_host"
  docker compose exec -d fw-ibertex sh -c \
    "echo \$\$ > /tmp/tcpdump_eq.pid; exec tcpdump -Z root -i span0 -nn -s 0 -U -w '${pcap_cont}' 'tcp port 443 or udp port 443' >/tmp/tcpdump_eq.log 2>&1"
  sleep 1

  "$@" || echo "  [aviso] El comando de tráfico devolvió código no cero"
  sleep 1

  docker compose exec -T fw-ibertex sh -c \
    "if [ -f /tmp/tcpdump_eq.pid ]; then kill -INT \$(cat /tmp/tcpdump_eq.pid) 2>/dev/null || true; sleep 1; rm -f /tmp/tcpdump_eq.pid; fi"

  if [ -s "$pcap_host" ]; then
    local pkts
    pkts=$(tcpdump -nn -r "$pcap_host" 2>/dev/null | wc -l || echo "?")
    echo "    OK: ${pcap_host} (${pkts} paquetes)"
  else
    echo "    [AVISO] ${pcap_host} está vacío."
    docker compose exec -T fw-ibertex cat /tmp/tcpdump_eq.log 2>/dev/null || true
  fi
}

echo "================================================================"
echo " Generación de tráfico QUIC/HTTP3, ECH y evasión · Ibertex T6"
echo "================================================================"

# 1. HTTP/3 sobre QUIC (UDP/443) con Chromium hacia caddy-h3 (192.168.20.12)
capture_flow "01_quic_h3" bash -c '
  for i in 1 2 3; do
    docker compose exec -T clients-sede timeout 15 chromium \
      --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
      --enable-quic --origin-to-force-quic-on=h3.ibertex.local:443 \
      --ignore-certificate-errors --user-data-dir="/tmp/chr_h3_${i}" \
      --dump-dom https://h3.ibertex.local >/dev/null 2>&1 || true
    docker compose exec -T clients-sede rm -rf "/tmp/chr_h3_${i}"
  done
'

# 2. ECH (Encrypted Client Hello) real vs TLS 1.3 estándar desde intruso hacia ext-ech (203.0.113.20)
capture_flow "02_ech_real" bash -c '
  docker compose exec -T intruso /usr/local/bin/ech-client --no-ech --url https://203.0.113.20/ --sni c2-ech.untrusted.local
  docker compose exec -T intruso /usr/local/bin/ech-client --url https://203.0.113.20/ --sni c2-ech.untrusted.local
  docker compose exec -T intruso /usr/local/bin/ech-client --url https://203.0.113.20/ --sni c2-ech.untrusted.local
'

# 3. Prueba de evasión alterando cipher suites (tls12-reduced conocido vs tls12-alt mutado)
capture_flow "03_evasion_ciphers" bash -c '
  docker compose exec -T intruso /usr/local/bin/tls_profile_client.py --profile tls12-reduced --insecure https://ext.untrusted.local >/dev/null
  docker compose exec -T intruso /usr/local/bin/tls_profile_client.py --profile tls12-alt --insecure https://ext.untrusted.local >/dev/null
  docker compose exec -T intruso /usr/local/bin/tls_profile_client.py --profile tls12-alt --insecure https://ext.untrusted.local >/dev/null
'

echo ""
echo "[OK] Capturas QUIC/ECH/evasión completadas en pcaps/ech_quic/."
