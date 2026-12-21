#!/usr/bin/env bash
# Genera tráfico cifrado legítimo reproducible desde los clientes de Ibertex
# (Sede Central y Delegación) hacia la DMZ y el servidor externo, capturando en
# el puerto espejo `span0` de fw-ibertex.
set -euo pipefail

mkdir -p pcaps/legit

capture_flow() {
  local name="$1"
  shift
  local pcap_host="pcaps/legit/${name}.pcap"
  local pcap_cont="/pcaps/legit/${name}.pcap"

  echo ">>> Capturando ${name} -> ${pcap_host}"
  rm -f "$pcap_host"
  # Lanzar tcpdump en fw-ibertex escuchando sobre span0 (-Z root evita Permission denied en carpetas compartidas)
  docker compose exec -d fw-ibertex sh -c \
    "echo \$\$ > /tmp/tcpdump.pid; exec tcpdump -Z root -i span0 -nn -s 0 -U -w '${pcap_cont}' 'tcp port 443 or udp port 443' >/tmp/tcpdump.log 2>&1"
  sleep 1

  # Ejecutar el comando generador de tráfico
  "$@" || echo "  [aviso] El comando de tráfico devolvió código no cero"
  sleep 1

  # Detener tcpdump limpiamente para volcar buffers
  docker compose exec -T fw-ibertex sh -c \
    "if [ -f /tmp/tcpdump.pid ]; then kill -INT \$(cat /tmp/tcpdump.pid) 2>/dev/null || true; sleep 1; rm -f /tmp/tcpdump.pid; fi"

  if [ -s "$pcap_host" ]; then
    local pkts
    pkts=$(tcpdump -nn -r "$pcap_host" 2>/dev/null | wc -l || echo "?")
    echo "    OK: ${pcap_host} (${pkts} paquetes)"
  else
    echo "    [AVISO] ${pcap_host} está vacío. Log de tcpdump:"
    docker compose exec -T fw-ibertex cat /tmp/tcpdump.log 2>/dev/null || true
  fi
}

echo "================================================================"
echo " Generación de tráfico cifrado legítimo · Escenario Ibertex T6"
echo "================================================================"

# 1. curl (Sede Central -> DMZ por FQDN con SNI 'd' y por IP directa sin SNI 'i')
capture_flow "01_curl_sede" bash -c '
  for i in 1 2 3; do
    docker compose exec -T clients-sede curl -fsS https://web.ibertex.local >/dev/null
  done
  # Petición por IP directa para observar JA4 con indicador "i" (sin SNI)
  docker compose exec -T clients-sede curl -fsSk https://192.168.20.10 >/dev/null
'

# 2. Python requests (Sede Central -> DMZ, comparte OpenSSL del sistema)
capture_flow "02_python_requests_sede" bash -c '
  for i in 1 2 3; do
    docker compose exec -T clients-sede python3 -c "import requests; r=requests.get(\"https://web.ibertex.local\", timeout=10); print(r.status_code)" >/dev/null
  done
'

# 3. wget (Delegación -> DMZ)
capture_flow "03_wget_deleg" bash -c '
  for i in 1 2 3; do
    docker compose exec -T clients-deleg wget -qO /dev/null https://web.ibertex.local
  done
'

# 4. Cliente Go net/http (Delegación -> DMZ, pila crypto/tls propia de Go)
capture_flow "04_go_http_deleg" bash -c '
  for i in 1 2 3; do
    docker compose exec -T clients-deleg /usr/local/bin/go-client https://web.ibertex.local >/dev/null
  done
'

# 5. OpenSSL s_client (TLS 1.3 y TLS 1.2 explícito para comparar prefijo t13d vs t12d)
capture_flow "05_openssl_sclient_sede" bash -c '
  docker compose exec -T clients-sede sh -c "echo | openssl s_client -connect web.ibertex.local:443 -servername web.ibertex.local -tls1_3 >/dev/null 2>&1"
  docker compose exec -T clients-sede sh -c "echo | openssl s_client -connect web.ibertex.local:443 -servername web.ibertex.local -tls1_2 >/dev/null 2>&1"
'

# 6. Chromium headless (5 ejecuciones independientes para demostrar aleatorización JA3 vs estabilidad JA4)
capture_flow "06_chromium_sede" bash -c '
  for i in 1 2 3 4 5; do
    docker compose exec -T clients-sede timeout 15 chromium \
      --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
      --ignore-certificate-errors --user-data-dir="/tmp/chr_${i}" \
      --dump-dom https://web.ibertex.local >/dev/null 2>&1 || true
    docker compose exec -T clients-sede rm -rf "/tmp/chr_${i}"
  done
'

# 7. Perfil TLS personalizado desde nodo intruso hacia servidor externo autofirmado (JA4 + JA4X)
capture_flow "07_custom_tls_ext" bash -c '
  for i in 1 2 3; do
    docker compose exec -T intruso /usr/local/bin/tls_profile_client.py \
      --profile tls12-reduced --insecure https://ext.untrusted.local >/dev/null
  done
'

echo ""
echo "[OK] Capturas legítimas completadas en pcaps/legit/."
echo "Siguiente paso: make extract"
