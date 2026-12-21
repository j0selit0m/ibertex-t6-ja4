# T6 · Análisis de tráfico cifrado con JA4+ (Ibertex Logística)

Repositorio del Trabajo 6 del Módulo 2 (*Seguridad en Redes de Datos*, Máster de Seguridad TIC, Universidad de Sevilla).

> **Estado actual:** Infraestructura Ibertex + **Nivel Mínimo completado y verificado** (`JA4`, `JA4S`, `JA4X`, curación de base de huellas y análisis de colisiones/estabilidad) + **Nivel Ampliación completado y verificado** (Zeek 7.2 + FoxIO JA4 y Suricata 8.0 sobre `span0`, reinyección segura con `tcpreplay`, Caddy HTTP/3 QUIC, ECH real en Go 1.24, prueba de evasión y métricas comparativas) + **Nivel Excelencia implementado y evaluado** (servidor MCP para `tshark`, agente dual Ollama/API nube y evaluador de acierto/error/alucinaciones).  
> **Guía técnica detallada (arquitectura, explicación de cada archivo y resultados):** lee [docs/GUIA_PROYECTO.md](docs/GUIA_PROYECTO.md).

---

## Estructura rápida del proyecto

```text
Topic6/
├── Vagrantfile            # 1 comando (`vagrant up`): VM Ubuntu 24.04 (VirtualBox o VMware)
├── docker-compose.yml     # Escenario Ibertex aislado (4 redes P7 + nodos + Caddy H3 + ECH + Zeek + Suricata)
├── Makefile               # Comandos rápidos (up, check-net, trim-pcaps, legit, extract, rules, ech-quic, replay, eval, excelencia, clean, down)
├── README.md              # Esta guía rápida de despliegue
├── docs/                  # GUIA_PROYECTO.md (guía técnica completa del proyecto)
├── referencias/           # PDFs del módulo (catálogo, P5, P6, P7 y resumen)
├── provision/             # Aprovisionamiento de la VM (Docker, tshark, tcpreplay)
├── lab/                   # PKI, firewall iptables+SPAN pre-NAT, servidores (Apache, Caddy H3, ECH), clientes y sensores (Zeek, Suricata)
├── mcp_tshark/            # Servidor MCP JSON-RPC 2.0 sobre stdio conectado a tshark y ja4db.csv
├── scripts/               # Scripts de red, tráfico, extracción JA4+, replay, benchmark y evaluación LLM
├── fingerprints/          # ja4db.csv (base de huellas curada)
├── pcaps/                 # legit/ (lab), malware/ (10 PCAPs públicos recortados a handshakes TLS, 4,58 MB), ech_quic/, replay/
└── output/                # summary_report.md, ampliacion_report.md, excelencia_report.md, CSVs y logs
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

## Comandos de verificación (Nivel Mínimo, Ampliación y Excelencia)

Dentro de la VM (`cd /vagrant`). Si quieres validar todo rápidamente tras un `git clone` limpio, basta con ejecutar `make check-net && make eval` (`make eval` genera automáticamente `pcaps/legit/`, `extracted_flows.csv`, reglas y `pcaps/ech_quic/` si aún no existen):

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

# 7. Excelencia: evaluar agente LLM + servidor MCP de tshark (local Ollama o API en la nube)
python3 scripts/eval_excelencia.py --models ollama:qwen2.5:3b
# Comparativa completa con modelo en la nube (Gemini u OpenAI):
# GEMINI_API_KEY="..." python3 scripts/eval_excelencia.py --models ollama:qwen2.5:3b gemini:gemini-3.5-flash-lite
cat output/excelencia_report.md
```

Para añadir nuevas capturas públicas de malware (sin ejecutar nunca binarios), deposita el PCAP completo en `pcaps/malware_og/` siguiendo [pcaps/malware/README.md](pcaps/malware/README.md) y ejecuta `make trim-pcaps && make extract && make rules && make eval`.

---

## Resumen de resultados verificados

| Nivel | Métrica principal | Resultado | Informe |
|---|---|---|---|
| **Mínimo** | Flujos / entradas curadas / JA4 únicos | 919 / 62 / 33 (Chromium `10 → 1`, Latrodectus `66 → 9`, Qakbot `49 → 10`) | [output/summary_report.md](output/summary_report.md) |
| **Ampliación** | Zeek 7.2 + FoxIO vs Suricata 8.0.9 (10 familias) | TPR `157/157 (100 %)` vs `146/157 (93 %)` · FPR `0/168 (0,00 %)` | [output/ampliacion_report.md](output/ampliacion_report.md) |
| **Ampliación** | QUIC HTTP/3, ECH real (Go 1.24) y evasión | QUIC `3/3` · ECH `0xfe0d` oculta SNI · `tls12-alt` evade `100 %` firma exacta | [output/ampliacion_report.md](output/ampliacion_report.md) |
| **Excelencia** | `ollama:qwen2.5:3b` (baseline → MCP) | `7/10` (`96,2 %` aluc.) → `8/10` (`13,1 %` aluc., `$0,00` API) | [output/excelencia_report.md](output/excelencia_report.md) |
| **Excelencia** | `gemini-3.5-flash-lite` (baseline → MCP) | `9/10` (`90,7 %` aluc.) → `9/10` (`0,0 %` aluc., `0/111`, ≈ `$0,0792 USD`) | [output/excelencia_report.md](output/excelencia_report.md) |

---

## Apagado limpio

```bash
# Dentro de la VM (opcional):
make down
exit

# En PowerShell (libera RAM y guarda la VM para el siguiente `vagrant up`):
vagrant halt
```
