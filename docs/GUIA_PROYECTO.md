# Guía técnica del proyecto · T6: Análisis de tráfico cifrado con JA4+

> **Propósito de este documento:** explicar de forma clara y completa cómo está construido el laboratorio, qué hace cada carpeta/archivo y qué resultados reales están verificados en los tres niveles del trabajo (**Nivel Mínimo**, **Ampliación** y **Excelencia**).  
> Para instrucciones rápidas de arranque, consulta [README.md](../README.md).

---

## 1. Contexto y encaje con el Módulo 2 (Ibertex Logística)

Este trabajo corresponde al **T6 (Bloque C · *"Detectar y engañar: ¿cómo lo vemos nosotros?"*)** del catálogo (`referencias/Catalogo_trabajos_fin_modulo.pdf`, pág. 8). Conecta directamente las prácticas del módulo:

- **Práctica 5 (Wireshark e `iptables`):** en la P5 Wireshark inspeccionaba HTTP y reproducía llamadas VoIP en claro. Hoy casi todo el tráfico corporativo y malicioso viaja cifrado con TLS 1.2/1.3 o QUIC, por lo que la inspección clásica de *payload* queda ciega.
- **Práctica 6 (ACLs y 802.1X):** la ausencia de 802.1X explica cómo el atacante del incidente se conectó a una toma de red libre.
- **Práctica 7 (NAT, escenario multisede y demo NGFW comercial):** heredamos las subredes de **Ibertex** y el firewall `iptables` (`FORWARD DROP` + `PAT/MASQUERADE`). Frente al NGFW comercial de la demo (motor propietario o descifrado TLS MiTM), este trabajo demuestra cómo **identificar clientes, aplicaciones y malware con software libre y sin descifrar tráfico**, mediante huellas criptográficas **JA4+**.

---

## 2. Arquitectura del laboratorio

Todo se despliega dentro de una VM Ubuntu 24.04 (8 GB RAM / 4 vCPU en VirtualBox o 6 GB / 4 vCPU en VMware) con `vagrant up`. Dentro, Docker Compose levanta **4 redes aisladas** (`internal: true`, sin salida a Internet para cumplir la norma ética 3.2) y **10 contenedores**:

```mermaid
flowchart LR
  subgraph SEDE["Sede Central · 192.168.50.0/24"]
    C1["clients-sede (.10)\ncurl, Python, OpenSSL, Chromium"]
    INT["intruso (.99)\ntoma libre · perfil TLS anómalo + ECH"]
  end

  subgraph DELEG["Delegación · 192.168.70.0/24"]
    C2["clients-deleg (.10)\nGo 1.24 net/http, wget"]
  end

  subgraph DMZ["CPD / DMZ Frontend · 192.168.20.0/24"]
    WEB["apache-tls (.10)\nHTTPS TLS 1.2/1.3 + HTTP/2"]
    H3["caddy-h3 (.12)\nHTTP/3 sobre QUIC (UDP/443)"]
  end

  subgraph EXT["Exterior simulado · 203.0.113.0/24"]
    EXTS["ext-https (.10)\nHTTPS cert autofirmado"]
    EXTE["ext-ech (.20)\nServidor TLS 1.3 ECH real (Go 1.24)"]
  end

  FW["fw-ibertex (.254 en cada red)\niptables FORWARD DROP + PAT\nPuerto espejo span0 (pre-NAT)"]

  SEDE --> FW
  DELEG --> FW
  FW --> DMZ
  FW --> EXT
  FW -.mirror span0.-> SENS["Captura tcpdump/tshark\nZeek 7.2 (FoxIO JA4) · Suricata 8.0.9"]
```

### Decisión clave de diseño: puerto espejo `span0` en modo **pre-NAT**
En `fw-ibertex`, la interfaz virtual `span0` (`dummy` en modo promiscuo) espeja el tráfico mediante `tc clsact` + `mirred` en sentido **`ingress` y `egress` sobre las interfaces LAN internas** (`IF_SEDE` e `IF_DELEG`).

**¿Por qué pre-NAT y no en la interfaz WAN?**
1. Evita la asimetría TCP causada por el `PAT/MASQUERADE` (donde la ida tiene IP interna `192.168.50.99` y la vuelta en WAN llega a `203.0.113.254`).
2. Garantiza **1 sola copia** de cada paquete en ambos sentidos (sin duplicados).
3. Permite que `tshark`, Zeek y Suricata reconstruyan sesiones completas (`JA4 + JA4S + JA4X`) viendo siempre la **IP interna real del host** (`192.168.50.99`), igual que en un despliegue SOC real.

---

## 3. Cómo leer las huellas JA4, JA4S y JA4X

- **`JA4` (cliente TLS/QUIC)** — formato `a_b_c` (36 caracteres). Ejemplo de Chromium: `t13d1517h2_8daaf6152771_cb7bf5808d99`
  - `a` (`t13d1517h2`): protocolo (`t` TCP, `q` QUIC), versión (`13` TLS 1.3), `d`/`i` (dominio SNI vs IP directa), nº de *cipher suites* (`15`), nº de extensiones (`17`) y primer ALPN (`h2`, `h1`, `00`).
  - `b` (`8daaf6152771`): SHA-256 truncado (12 hex) de los *cipher suites* **ordenados** (sin GREASE).
  - `c` (`cb7bf5808d99`): SHA-256 truncado de las *extensiones* **ordenadas** (sin SNI ni ALPN) + algoritmos de firma.
- **`JA4S` (servidor, `ServerHello`)** — formato `{proto}{ver}{exts}{alpn}_{cipher_elegido}_{hash_exts}`. Ejemplo AsyncRAT: `t100200_c014_5333cdffa7d9`.
- **`JA4X` (certificado X.509)** — formato `{hash_OIDs_Issuer}_{hash_OIDs_Subject}_{hash_OIDs_Extensions}`. Identifica la plantilla estructural del certificado. En **TLS 1.3** el certificado viaja cifrado, por lo que `JA4X` solo es visible pasivamente en **TLS ≤ 1.2**.

---

## 4. Estructura del repositorio (qué hay en cada carpeta)

| Ruta | Contenido y función |
|---|---|
| `Vagrantfile` | Despliegue en 1 comando (`vagrant up`): VM Ubuntu 24.04 (VirtualBox o VMware). |
| `docker-compose.yml` | Define las 4 redes aisladas de Ibertex y los 10 contenedores del escenario (firewall, servidores, clientes y sensores). |
| `Makefile` | Comandos cortos: `up`, `status`, `check-net`, `trim-pcaps`, `legit`, `extract`, `rules`, `ech-quic`, `replay`, `eval`, `excelencia`, `clean`, `down`. |
| `README.md` | Guía rápida de instalación, arranque y pruebas. |
| `docs/` | Documentación técnica del equipo (`GUIA_PROYECTO.md`). |
| `referencias/` | PDFs del Módulo 2 (excluidos de Git en `.gitignore`, solo locales). |
| `provision/provision.sh` | Instala Docker, `tshark` 4.4+ (PPA Wireshark), `tcpdump`, `tcpreplay`, FoxIO `ja4.py` y módulos de kernel. |
| `lab/pki/gen_certs.sh` | Genera la CA corporativa de Ibertex, el cert de DMZ y un cert autofirmado externo en `lab/pki/out/`. |
| `lab/fw/` | Firewall `iptables` (P7: `FORWARD DROP` + `MASQUERADE`) y creación del puerto espejo `span0` pre-NAT. |
| `lab/servers/apache/` | Apache 2.4 HTTPS (TLS 1.2/1.3 + HTTP/2) en `192.168.20.10:443`. |
| `lab/servers/caddy-h3/` | Caddy 2 con soporte HTTP/3 sobre QUIC (UDP/443) en `192.168.20.12:443`. |
| `lab/servers/ext-https/` | Servidor HTTPS externo con certificado autofirmado en `203.0.113.10:443`. |
| `lab/servers/ext-ech/` | Servidor TLS 1.3 con ECH real en Go 1.24 (`203.0.113.20:443`, `cover.iber-cdn.local` → `c2-ech.untrusted.local`). |
| `lab/clients/` | Imagen *multi-stage* con `curl`, `wget`, `python3` (`requests`), cliente Go 1.24 (`go-client.go`), cliente ECH (`ech-client.go`), `openssl`, `chromium` headless y `tls_profile_client.py`. |
| `lab/sensors/zeek/` | Contenedor Zeek 7.2 + plugin oficial FoxIO JA4 y script `ibertex-ja4.zeek` conectado a `span0`. |
| `lab/sensors/suricata/` | Contenedor Suricata 8.0.9 con reglas `ja4.hash` autogeneradas (`rules/ibertex-ja4.rules`) sobre `span0`. |
| `mcp_tshark/server.py` | Servidor MCP JSON-RPC 2.0 sobre `stdio` con 6 herramientas seguras de solo lectura sobre `tshark`, `ja4db.csv` y logs Zeek/Suricata. |
| `scripts/check_network.sh` | Comprueba conectividad HTTPS, Caddy H3, ECH, PAT, bloqueo Sede↔Delegación, `span0` y sensores (9/9 comprobaciones). |
| `scripts/trim_malware_pcaps.py` | Recorta PCAPs completos de `pcaps/malware_og/` a solo handshakes TCP+TLS/QUIC en `pcaps/malware/`, verificando 100 % igualdad de huellas JA4 y generando `SHA256SUMS*.txt`. |
| `scripts/generate_legit.sh` | Captura 7 PCAPs de tráfico legítimo + perfil anómalo simulado sobre `span0` en `pcaps/legit/`. |
| `scripts/extract_ja4.py` | Extrae `JA4`, `JA4_r`, `JA3`, `JA4S` y `JA4X` (parser ASN.1 DER propio), cura ruido de fondo de Windows, analiza colisiones (`a_b_c`, `b_c`, `b`, `c`) y genera `ja4db.csv` y `summary_report.md`. |
| `scripts/gen_suricata_rules.py` | Genera automáticamente `lab/sensors/suricata/rules/ibertex-ja4.rules` desde `fingerprints/ja4db.csv`. |
| `scripts/generate_ech_quic.sh` | Genera `01_quic_h3.pcap`, `02_ech_real.pcap` y `03_evasion_ciphers.pcap` en `pcaps/ech_quic/`. |
| `scripts/rewrite_pcap_ip.py` y `replay_malware.sh` | Reescribe de forma ética la IP cliente a `192.168.50.99` y reinyecta los PCAPs con `tcpreplay` sobre `span0`. |
| `scripts/benchmark_sensors.py` | Suite `make eval`: autosuficiente en clonado limpio, evalúa Zeek vs Suricata y genera `ampliacion_report.md` y `metrics_comparison.csv`. |
| `scripts/llm_tshark_agent.py` y `eval_excelencia.py` | Agente dual (Ollama local / Gemini API) conectado al servidor MCP y evaluador automático de acierto/alucinaciones sobre 10 casos (`excelencia_report.md` y `excelencia_metrics.csv`). |
| `fingerprints/ja4db.csv` | Base de huellas curada (62 entradas, formato LF limpio listo para Zeek y Suricata). |
| `pcaps/malware/` | **10 capturas públicas recortadas únicamente a handshakes TLS/QUIC** (4,58 MB en total frente a 185,00 MB originales, -97,5 %), con hashes en `SHA256SUMS.txt` y `SHA256SUMS_ORIGINAL.txt`. **No se ejecuta malware vivo ni se incluyen payloads.** |
| `pcaps/malware_og/` | Solo local (excluida en `.gitignore`): copias originales completas descargadas de Malware-Traffic-Analysis.net. |
| `output/` | Informes y métricas versionados: `summary_report.md`, `ampliacion_report.md`, `metrics_comparison.csv`, `excelencia_report.md` y `excelencia_metrics.csv`. |

---

## 5. Resultados reales verificados en el Nivel Mínimo

Resumen de las evidencias obtenidas en `output/summary_report.md` y `fingerprints/ja4db.csv` (**919 `ClientHello`**, **33 huellas JA4 únicas**, **62 entradas curadas**, **`JA4S` en 60/62 entradas**, **`JA4X` en 36/62 entradas** — 100 % de los flujos TLS ≤ 1.2):

1. **Resistencia de JA4 frente a la ruptura de JA3 (aleatorización de extensiones):**
   - `06_chromium_sede.pcap`: 10 conexiones TLS → **10 hashes JA3 distintos** frente a **1 único JA4** (`t13d1517h2_8daaf6152771_cb7bf5808d99`).
   - En malware real: `latrodectus.pcap` baja de **66 JA3 a 9 JA4 (-86 %)**, `qakbot.pcap` de **49 JA3 a 10 JA4 (-80 %)**, `cobaltstrike.pcap` de 14 a 7, `darkgate.pcap` de 13 a 6 y `asyncrat.pcap` de 11 a 7.
2. **Colisiones de pila TLS (`14` exactas `a_b_c` y `10` de librería `b_c`):**
   - Familias distintas que comparten pila Windows/WinHTTP producen la misma huella exacta: `asyncrat` + `darkgate` (`t13d201000_2b729b4bf6f3_29829a46703f`), `lumma` + `sectoprat` (`t13d201200_2b729b4bf6f3_e24568c0d440`), `icedid` + `pikabot` + `socgholish` (`t12d210700_76e208dd3e22_2dae41c691ec`).
   - Solapamiento parcial entre legítimo y malware: `go_http_deleg` (Go 1.24, `t13d131000_f57a46bbacb6_e7c285222651`) comparte la parte de extensiones `c = e7c285222651` con `lumma` (`t13i140900_cbb2034c60b8_e7c285222651`), y `chromium_sede` comparte los *cipher suites* `b = 8daaf6152771` con múltiples capturas Windows.
3. **Indicadores maliciosos de alta señal (`157` flujos `malware`):**
   - **AsyncRAT (`asyncrat.pcap`, puerto `3232`):** triplete completo `JA4=t10i060500_4dc025c38c38_950472255fe9` (TLS 1.0 sin SNI), `JA4S=t100200_c014_5333cdffa7d9`, `JA4X=c9ed8d15cf91_7022c563de38_0147df7a0c11`.
   - **SocGholish (`socgholish.pcap`, puerto `25658`):** `t10i070500_c50f5591e341_950472255fe9` (6 flujos TLS 1.0 sin SNI) + `JA4X=7022c563de38_7022c563de38_0147df7a0c11`.
   - **Pikabot (`pikabot.pcap`, puertos `2224`/`2967`/`9785`):** `t12i190700_d83cc789557e_7af1ed941c26` (75 flujos C2 TLS 1.2 sin SNI) + `JA4X=1a59268f55e5_1a59268f55e5_795797892f9c`.
   - **Qakbot (`qakbot.pcap`, puerto `2222`):** `t13i201000_2b729b4bf6f3_9e7b989ebec8` y `t13i201100_2b729b4bf6f3_2e4f304f1f45` (51 flujos TLS 1.3 sin SNI).
   - **Lumma (`lumma.pcap`) y SectopRAT (`sectoprat.pcap`):** `t13d201200_2b729b4bf6f3_e24568c0d440` (16 flujos) y `t13i140900_cbb2034c60b8_e7c285222651` (2 flujos Go sin SNI).
4. **Diferenciación de certificados mediante `JA4X` (TLS 1.2):**
   - Apache corporativo de Ibertex (`openssl_sclient` TLS 1.2): `2166164053c1_2166164053c1_45d7c2f59ec8`.
   - Servidor externo autofirmado (`custom_tls_ext`): `7d5dbb3783b4_7d5dbb3783b4_ecad00239dd7`.
5. **Curación contra falsos positivos:**
   - De los **891 flujos** de las 10 capturas de malware, se separaron **157 `malware`** (alta confianza), **594 `malware_shared_stack`** (pilas Windows/WinHTTP/Edge compartidas con tráfico legítimo, incluyendo `cobaltstrike`, `icedid` y `latrodectus`) y **140 `os_background`** (telemetría pura Microsoft/Windows/Bing/MSN/WNS). Así Zeek y Suricata mantienen **0,00 % de falsos positivos**.

---

## 6. Fase Ampliación (implementada y verificada en frío)

Resumen de la infraestructura y evidencias obtenidas en `output/ampliacion_report.md` y `output/metrics_comparison.csv` sobre las **10 familias recortadas**:

1. **Zeek 7.2 + FoxIO JA4 (`zeek-sensor`)** sobre `span0`: carga dinámica de `fingerprints/ja4db.csv` vía Input Framework (`ibertex-ja4.zeek`) y emisión en tiempo real en `notice.log` (`JA4_Malware_Match`, `JA4_Anomalous_Match`, `JA4_SelfSigned_External`, `JA4_QUIC_Observed`).
2. **Suricata 8.0.9 (`suricata-sensor`)** sobre `span0`: generación automática de **10 reglas `ja4.hash`** (8 de malware, 1 anómala, 1 QUIC) en `ibertex-ja4.rules`, con eventos en `output/suricata/eve.json`.
3. **Reinyección ética y segura (`scripts/rewrite_pcap_ip.py` + `tcpreplay`)**: reescritura de la IP del host infectado hacia `192.168.50.99` (`intruso`) preservando `ip.len` en tramas Ethernet de 60 B y con `span0` en MTU 9000.
4. **QUIC/HTTP3 (`caddy-h3`, `192.168.20.12`), ECH real (`ext-ech`, `203.0.113.20`) y evasión (`scripts/generate_ech_quic.sh`)**:
   - **QUIC:** ambos sensores detectan **3/3 flujos** y extraen `q13d0312h3_55b375c5d22e_178839b6cec1` sobre UDP/443 (22 eventos QUIC + 3 alertas en Suricata; 3 avisos en Zeek).
   - **ECH (Go 1.24):** oculta el SNI real (`c2-ech.untrusted.local`) tras `cover.iber-cdn.local` con extensión `0xfe0d` y cifra el certificado (`JA4_SelfSigned_External = 0`), dejando ciegos a filtros SNI/JA4X aunque sigue calculándose JA4 externo (`t13d0309h2_55b375c5d22e_1b8ac57cf182`).
   - **Evasión:** mutar *cipher suites* (`tls12-alt` frente a `tls12-reduced`) evade al **100 %** las firmas exactas `ja4.hash` en Suricata (`1/3`), mientras Zeek mitiga parcialmente la evasión en TLS ≤ 1.2 correlacionando certificados autofirmados externos (`3/3` alertas `JA4_SelfSigned_External`).
5. **Métricas comparativas (`make eval`, verificadas tras arranque en frío):**
   - **Zeek 7.2 + FoxIO:** TPR **157/157 (100,0 %)**, FPR **0/168 (0,00 %)**, latencia mediana **0,52 s**, RAM **122,2 MiB**, CPU **2,10 %**.
   - **Suricata 8.0.9:** TPR **146/157 (93,0 %)**, FPR **0/168 (0,00 %)**, latencia mediana **0,54 s**, RAM **51,74 MiB**, CPU **2,67 %**.
   - **Hallazgo de interoperabilidad TLS 1.0:** los **11 flujos** no alertados por Suricata corresponden exactamente a **AsyncRAT (5 flujos, puerto 3232)** y **SocGholish (6 flujos, puerto 25658)**, ambos en TLS 1.0 sin extensión `13` (`signature_algorithms`), donde Suricata 8 añade un guion bajo final `_` antes del SHA-256 de la parte `c` (`1a3805c3aa63` frente a `950472255fe9` en FoxIO/`tshark`/Zeek).

---

## 7. Fase Excelencia (implementada y evaluada sobre 10 casos: local vs nube)

Implementación conforme a la norma común 3.1 del catálogo (*«La IA es una herramienta que se evalúa, no un oráculo»*):

1. **Servidor MCP para `tshark` ([mcp_tshark/server.py](../mcp_tshark/server.py)):** servidor JSON-RPC 2.0 sobre `stdio` con 6 herramientas seguras de solo lectura (`list_pcaps`, `pcap_overview`, `extract_tls_quic_flows`, `lookup_ja4_db`, `inspect_stream_handshake`, `query_sensor_alerts`).
2. **Agente dual ([scripts/llm_tshark_agent.py](../scripts/llm_tshark_agent.py)):** cliente MCP real con soporte para **Ollama local** y **APIs en la nube (Gemini / OpenAI)**.
3. **Evaluador automático contra datos reales ([scripts/eval_excelencia.py](../scripts/eval_excelencia.py)):** contrasta cada respuesta frente a `tshark` en **10 PCAPs del laboratorio** (`C1`–`C10`: Go 1.24, Chromium, Lumma, AsyncRAT, Cobalt Strike recortado, QUIC/HTTP3, ECH real, evasión de cifrados, Pikabot y Qakbot; resultados en `output/excelencia_report.md` y `output/excelencia_metrics.csv`):
   - **`ollama:qwen2.5:3b` (`baseline` sin herramientas):** **70,0 % acierto (7/10)**, **96,2 % alucinaciones (51/53 entidades inventadas)**, 2 086 + 1 854 tokens, 61,2 s.
   - **`ollama:qwen2.5:3b` (`mcp_tshark` conectado al MCP):** **80,0 % acierto (8/10)**, **13,1 % alucinaciones (8/61 entidades)**, 22 llamadas MCP, 66 339 + 6 691 tokens, 276,8 s.
   - **`gemini:gemini-3.5-flash-lite` (`baseline` sin herramientas):** **90,0 % acierto (9/10)**, **90,7 % alucinaciones (39/43 entidades inventadas)**, 1 887 + 2 107 tokens, 58,1 s.
   - **`gemini:gemini-3.5-flash-lite` (`mcp_tshark` conectado al MCP):** **90,0 % acierto (9/10)**, **0,0 % alucinaciones (0/111 entidades inventadas)**, 41 llamadas MCP, 191 208 + 6 394 tokens, 220,2 s.
4. **Trazabilidad (Norma 3.1) y análisis crítico:**
   - **Hardware local Ollama (`qwen2.5:3b`, digest `357c53fb659c`, 1,9 GB):** Intel Core i7-9750H @ 2.60 GHz (6 núcleos / 12 hilos), 15,91 GB RAM, NVIDIA GeForce GTX 1650 (4096 MiB VRAM, driver 537.42). Coste API: **$0,00** (`338,0 s` cómputo local).
   - **Modelo nube:** `gemini-3.5-flash-lite` (`temperature=0.0`, Google AI Studio). Coste estimado (tarifa pública estándar $0,30/1M entrada y $2,50/1M salida): `193 095` entrada + `8 501` salida ≈ **$0,0792 USD**.
   - **Limitaciones observadas:** sin MCP ambos modelos inventan >90 % de las evidencias. Con MCP, `qwen2.5:3b` omite `lookup_ja4_db` en Pikabot y Qakbot (fallando la clasificación) y devuelve *placeholders* en Cobalt Strike/evasión; `gemini-3.5-flash-lite` elimina por completo las alucinaciones (`0/111` citas, incluidas 52 en Pikabot), aunque sufrió un único `parse_error` JSON en `C8_evasion_ciphers` tras ejecutar correctamente 5 llamadas MCP.

---

## 8. Entrega final

La memoria y el guion del vídeo de demostración se entregan **fuera del repositorio** (en la carpeta de entrega del módulo):

1. **Memoria** (máximo 15 páginas): `MEMORIA_T6_JA4.md` y su exportación en PDF `MEMORIA_T6_JA4.pdf`.
2. **Guion del vídeo de demostración** (máximo 5 minutos): `GUION_VIDEO.md`.
