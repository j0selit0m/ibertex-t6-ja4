# T6 · Análisis de tráfico cifrado con JA4+ (Ibertex Logística)

Repositorio del Trabajo 6 del Módulo 2 (*Seguridad en Redes de Datos*, Máster de Seguridad TIC, Universidad de Sevilla).

> **Estado actual:** Infraestructura Ibertex + **Nivel Mínimo completado y verificado** (`JA4`, `JA4S`, `JA4X`, curación de base de huellas y análisis de colisiones/estabilidad) + **Nivel Ampliación completado y verificado** (Zeek 7.2 + FoxIO JA4 y Suricata 8.0 sobre `span0`, reinyección segura con `tcpreplay`, Caddy HTTP/3 QUIC, ECH real en Go 1.24, prueba de evasión y métricas comparativas).  
> **Guía técnica detallada (arquitectura, explicación de cada archivo y resultados):** lee [docs/GUIA_PROYECTO.md](docs/GUIA_PROYECTO.md).

---

## Estructura rápida del proyecto

```text
Topic6/
├── Vagrantfile            # 1 comando (`vagrant up`): VM Ubuntu 24.04 (VirtualBox o VMware)
├── docker-compose.yml     # Escenario Ibertex aislado (4 redes P7 + nodos + Caddy H3 + ECH + Zeek + Suricata)
├── Makefile               # Comandos rápidos (up, check-net, legit, extract, ech-quic, replay, eval, down)
├── README.md              # Esta guía rápida de despliegue
├── docs/                  # GUIA_PROYECTO.md (y memoria/guion al final)
├── referencias/           # PDFs del módulo (catálogo, P5, P6, P7 y resumen)
├── provision/             # Aprovisionamiento de la VM (Docker, tshark, tcpreplay)
├── lab/                   # PKI, firewall iptables+SPAN pre-NAT, servidores (Apache, Caddy H3, ECH), clientes y sensores (Zeek, Suricata)
├── scripts/               # check_network.sh, generate_legit.sh, extract_ja4.py, gen_suricata_rules.py, generate_ech_quic.sh, replay_malware.sh, rewrite_pcap_ip.py, benchmark_sensors.py
├── fingerprints/          # ja4db.csv (base de huellas curada)
├── pcaps/                 # legit/ (lab), malware/ (PCAPs públicos pasivos), ech_quic/, replay/
└── output/                # summary_report.md, ampliacion_report.md, metrics_comparison.csv, logs Zeek/Suricata
```

---

## Requisitos previos

- **Windows / macOS:** VirtualBox 7.x + Vagrant, **o** VMware Workstation + Vagrant (`vagrant-vmware-desktop` + Vagrant VMware Utility).
- **Linux nativo (sin Vagrant):** Docker Engine + Compose v2, `tshark` ≥ 4.2, `tcpdump`, Python 3 y módulos de kernel `dummy`, `sch_clsact`, `cls_matchall`, `act_mirred`.

> **Nota si compartes esta carpeta comprimida (.zip):** excluye siempre la carpeta oculta `.vagrant/` (contiene estado local de la VM de tu PC).

---

## Despliegue en un solo comando

### Opción A · Windows / macOS con Vagrant (VirtualBox o VMware)
```powershell
# Con VirtualBox:
vagrant up

# Con VMware Workstation:
vagrant up --provider=vmware_desktop

vagrant ssh
cd /vagrant
```

### Opción B · Linux nativo
```bash
make up
```

---

## Comandos de verificación (Nivel Mínimo)

Dentro de la VM (`cd /vagrant`):

```bash
# 1. Ver estado de contenedores e interfaz espejo span0
make status

# 2. Verificar conectividad HTTPS, PAT, bloqueo iptables P7 y span0
make check-net

# 3. Generar tráfico cifrado de los 6 clientes legítimos + perfil TLS anómalo
make legit

# 4. Extraer JA4/JA4S/JA4X/JA3 (legit + malware), curar ja4db.csv y generar informe
make extract

# 5. Revisar informe analítico y base de huellas (Nivel Mínimo)
cat output/summary_report.md
cat fingerprints/ja4db.csv

# 6. Ampliación: generar capturas QUIC/ECH/evasión, reinyectar malware y obtener métricas Zeek vs Suricata
make ech-quic
make replay
make eval
cat output/ampliacion_report.md
```

Para añadir nuevas capturas públicas de malware (sin ejecutar nunca binarios), sigue las instrucciones de [pcaps/malware/README.md](pcaps/malware/README.md) y vuelve a ejecutar `make extract`.

---

## Apagado limpio

```bash
# Dentro de la VM (opcional):
make down
exit

# En PowerShell (libera RAM y guarda la VM para el siguiente `vagrant up`):
vagrant halt
```
