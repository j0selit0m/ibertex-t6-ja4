#!/usr/bin/env bash
# Aprovisionamiento de la VM Ubuntu 24.04 para el laboratorio T6 (JA4+)
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "=== [1/5] Instalando utilidades base y repositorios ==="
apt-get update -y
apt-get install -y --no-install-recommends \
  software-properties-common ca-certificates curl git make jq openssl \
  python3 python3-pip python3-venv \
  tcpdump tcpreplay iproute2

echo "=== [2/5] Instalando Wireshark/tshark 4.4+ (soporte JA4 nativo) ==="
add-apt-repository -y ppa:wireshark-dev/stable || true
apt-get update -y
echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
apt-get install -y --no-install-recommends tshark

echo "=== [3/5] Instalando Docker Engine y Docker Compose v2 ==="
apt-get install -y --no-install-recommends docker.io docker-compose-v2
usermod -aG docker,wireshark vagrant || true
systemctl enable --now docker

echo "=== [4/5] Cargando módulos de kernel para iptables y puerto SPAN (tc mirred) ==="
MODS=(
  dummy
  sch_ingress
  sch_clsact
  cls_matchall
  cls_u32
  act_mirred
  ip_tables
  iptable_filter
  iptable_nat
  nf_nat
  nf_conntrack
)
for m in "${MODS[@]}"; do
  modprobe "$m" || echo "[aviso] No se pudo cargar el módulo $m (puede estar integrado en el kernel)"
done
printf "%s\n" "${MODS[@]}" > /etc/modules-load.d/ibertex-t6.conf

echo "=== [5/5] Instalando implementación de referencia FoxIO JA4+ (uso académico) ==="
if [ ! -d /opt/ja4 ]; then
  git clone --depth 1 https://github.com/FoxIO-LLC/ja4.git /opt/ja4 || \
    echo "[aviso] No se pudo clonar FoxIO-LLC/ja4 (se usará extracción nativa de tshark)"
fi

echo "=== Verificación de tshark y soporte JA4 ==="
tshark --version | head -n 1
if tshark -G fields 2>/dev/null | awk -F'\t' '$3 == "tls.handshake.ja4" { found=1 } END { exit !found }'; then
  echo "[OK] tshark soporta nativamente el campo tls.handshake.ja4"
else
  echo "[AVISO] Esta versión de tshark no expone tls.handshake.ja4"
fi

echo "=== Aprovisionamiento completado ==="
echo "Entra en la VM con: vagrant ssh"
echo "Y ejecuta: cd /vagrant && make help"
