#!/usr/bin/env bash
# Firewall perimetral de Ibertex (basado en Práctica 5 y Práctica 7):
#   - Política FORWARD DROP por defecto + seguimiento de estado (conntrack)
#   - PAT (MASQUERADE) en la salida hacia el segmento exterior simulado
#   - Puerto espejo virtual `span0` mediante `tc mirred` (ingress de todas las interfaces)
set -euo pipefail

echo "[fw-ibertex] Detectando interfaces de red por subred..."
IF_SEDE=$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.50\./ {print $2; exit}')
IF_DELEG=$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.70\./ {print $2; exit}')
IF_DMZ=$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.20\./ {print $2; exit}')
IF_EXT=$(ip -4 -o addr show | awk '$4 ~ /^203\.0\.113\./ {print $2; exit}')

echo "  Sede Central (192.168.50.0/24) : ${IF_SEDE:-NO_DETECTADA}"
echo "  Delegación   (192.168.70.0/24) : ${IF_DELEG:-NO_DETECTADA}"
echo "  CPD / DMZ    (192.168.20.0/24) : ${IF_DMZ:-NO_DETECTADA}"
echo "  Exterior sim (203.0.113.0/24)  : ${IF_EXT:-NO_DETECTADA}"

echo "[fw-ibertex] Aplicando reglas iptables (política FORWARD DROP + PAT)..."
iptables -F
iptables -X
iptables -Z
iptables -t nat -F

# Política por defecto (Práctica 5 y 7: DROP en FORWARD)
iptables -P INPUT ACCEPT
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP

# Tráfico de vuelta de sesiones ya establecidas
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Sede Central -> DMZ (HTTPS TCP/443, HTTP/3 QUIC UDP/443, ICMP diagnóstico)
iptables -A FORWARD -i "$IF_SEDE" -o "$IF_DMZ" -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_SEDE" -o "$IF_DMZ" -p udp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_SEDE" -o "$IF_DMZ" -p icmp -j ACCEPT

# Delegación -> DMZ (HTTPS TCP/443, HTTP/3 QUIC UDP/443, ICMP diagnóstico)
iptables -A FORWARD -i "$IF_DELEG" -o "$IF_DMZ" -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_DELEG" -o "$IF_DMZ" -p udp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_DELEG" -o "$IF_DMZ" -p icmp -j ACCEPT

# Sede Central y Delegación -> Exterior simulado (HTTPS TCP/443, QUIC UDP/443)
# Nota: el firewall L4 permite salir por 443; no distingue tráfico legítimo de C2 cifrado.
iptables -A FORWARD -i "$IF_SEDE" -o "$IF_EXT" -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_SEDE" -o "$IF_EXT" -p udp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_DELEG" -o "$IF_EXT" -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i "$IF_DELEG" -o "$IF_EXT" -p udp --dport 443 -j ACCEPT

# Bloqueo explícito Sede <-> Delegación y Exterior -> LAN (aislamiento de segmentos)
# Cualquier otro flujo queda registrado y descartado por política DROP
iptables -A FORWARD -m limit --limit 5/s -j LOG --log-prefix "IBERTEX_FWD_DROP: " --log-level 4 || true

# PAT (MASQUERADE) en salida a Exterior simulado (Práctica 7, apartado 4.1)
iptables -t nat -A POSTROUTING -s 192.168.50.0/24 -o "$IF_EXT" -j MASQUERADE
iptables -t nat -A POSTROUTING -s 192.168.70.0/24 -o "$IF_EXT" -j MASQUERADE

echo "[fw-ibertex] Configurando puerto espejo virtual span0 (pre-NAT en LAN Sede/Delegación)..."
# Capturar ingress+egress en las interfaces LAN internas (pre-NAT) garantiza:
#   1) 1 sola copia de cada sentido (sin duplicados)
#   2) Flujos TCP simétricos incluso en tráfico con PAT/MASQUERADE hacia Exterior
#   3) Visibilidad de la IP interna real del host (ej. 192.168.50.99) en Zeek/Suricata
ip link delete span0 2>/dev/null || true
if ip link add span0 type dummy 2>/dev/null; then
  ip link set span0 mtu 9000 up promisc on
  for iface in "$IF_SEDE" "$IF_DELEG"; do
    [ -n "$iface" ] || continue
    tc qdisc del dev "$iface" clsact 2>/dev/null || true
    tc qdisc del dev "$iface" ingress 2>/dev/null || true
    if tc qdisc add dev "$iface" clsact 2>/dev/null; then
      tc filter add dev "$iface" ingress protocol all matchall \
        action mirred egress mirror dev span0
      tc filter add dev "$iface" egress protocol all matchall \
        action mirred egress mirror dev span0
    else
      # Respaldo si clsact no estuviera disponible
      tc qdisc add dev "$iface" handle ffff: ingress
      tc filter add dev "$iface" parent ffff: protocol all matchall \
        action mirred egress mirror dev span0
    fi
  done
  echo "[fw-ibertex] Puerto SPAN span0 activo (pre-NAT ingress+egress en $IF_SEDE y $IF_DELEG)."
else
  echo "[fw-ibertex] AVISO: no se pudo crear la interfaz dummy span0 (carga el módulo 'dummy' en el host)."
fi

echo "[fw-ibertex] Firewall operativo. Reglas FORWARD activas:"
iptables -L FORWARD -n -v --line-numbers

exec sleep infinity
