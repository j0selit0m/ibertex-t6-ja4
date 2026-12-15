# Guía técnica del proyecto · T6: Análisis de tráfico cifrado con JA4+

> **Propósito de este documento:** explicar de forma clara y completa cómo está construido el laboratorio, qué hace cada carpeta/archivo, qué resultados reales tenemos ya verificados en el **Nivel Mínimo** y qué pasos vienen en la **Ampliación**.  
> Para instrucciones rápidas de arranque, consulta [README.md](../README.md).

---

## 1. Contexto y encaje con el Módulo 2 (Ibertex Logística)

Este trabajo corresponde al **T6 (Bloque C · *"Detectar y engañar: ¿cómo lo vemos nosotros?"*)** del catálogo (`referencias/Catalogo_trabajos_fin_modulo.pdf`, pág. 8). Conecta directamente las prácticas del módulo:

- **Práctica 5 (Wireshark e `iptables`):** en la P5 Wireshark inspeccionaba HTTP y reproducía llamadas VoIP en claro. Hoy casi todo el tráfico corporativo y malicioso viaja cifrado con TLS 1.2/1.3 o QUIC, por lo que la inspección clásica de *payload* queda ciega.
- **Práctica 6 (ACLs y 802.1X):** la ausencia de 802.1X explica cómo el atacante del incidente se conectó a una toma de red libre.
- **Práctica 7 (NAT, escenario multisede y demo NGFW comercial):** heredamos las subredes de **Ibertex** y el firewall `iptables` (`FORWARD DROP` + `PAT/MASQUERADE`). Frente al NGFW comercial de la demo (motor propietario o descifrado TLS MiTM), este trabajo demuestra cómo **identificar clientes, aplicaciones y malware con software libre y sin descifrar tráfico**, mediante huellas criptográficas **JA4+**.

---

## 2. Arquitectura del laboratorio

Todo se despliega dentro de una VM Ubuntu 24.04 (8 GB RAM / 4 vCPU en VirtualBox) con `vagrant up`. Dentro, Docker Compose levanta **4 redes aisladas** (`internal: true`, sin salida a Internet para cumplir la norma ética 3.2):

```mermaid
flowchart LR
  subgraph SEDE["Sede Central · 192.168.50.0/24"]
    C1["clients-sede (.10)\ncurl, Python, OpenSSL, Chromium"]
    INT["intruso (.99)\ntoma libre · perfil TLS anómalo"]
  end

  subgraph DELEG["Delegación · 192.168.70.0/24"]
    C2["clients-deleg (.10)\nGo net/http, wget"]
  end

  subgraph DMZ["CPD / DMZ Frontend · 192.168.20.0/24"]
    WEB["apache-tls (.10)\nHTTPS TLS 1.2/1.3 + HTTP/2"]
    H3["caddy-h3 (.12)\n(Ampliación: HTTP/3 QUIC)"]
  end

  subgraph EXT["Exterior simulado · 203.0.113.0/24"]
    EXTS["ext-https (.10)\nHTTPS cert autofirmado"]
  end

  FW["fw-ibertex (.254 en cada red)\niptables FORWARD DROP + PAT\nPuerto espejo span0 (pre-NAT)"]

  SEDE --> FW
  DELEG --> FW
  FW --> DMZ
  FW --> EXT
  FW -.mirror span0.-> CAP["Captura (Mínimo: tcpdump/tshark)\nSensores (Ampliación: Zeek + Suricata)"]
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
| `Vagrantfile` | Despliegue en 1 comando (`vagrant up`): VM Ubuntu 24.04 (8 GB / 4 vCPU) en VirtualBox. |
| `docker-compose.yml` | Define las 4 redes aisladas de Ibertex y los contenedores del escenario. |
| `Makefile` | Comandos cortos: `make up`, `make status`, `make check-net`, `make legit`, `make extract`, `make down`. |
| `README.md` | Guía rápida de instalación, arranque y pruebas. |
| `docs/` | Documentación técnica del equipo (`GUIA_PROYECTO.md`, y al final la memoria y el guion del vídeo). |
| `referencias/` | Los 5 PDFs del Módulo 2 (catálogo de trabajos, P5, P6, P7 y resumen teórico). |
| `provision/provision.sh` | Instala Docker, `tshark` 4.4+ (PPA Wireshark), `tcpdump`, `tcpreplay`, FoxIO `ja4.py` y módulos de kernel. |
| `lab/pki/gen_certs.sh` | Genera la CA corporativa de Ibertex, el cert de DMZ y un cert autofirmado externo en `lab/pki/out/`. |
| `lab/fw/` | Firewall `iptables` (P7: `FORWARD DROP` + `MASQUERADE`) y creación del puerto espejo `span0` pre-NAT. |
| `lab/servers/apache/` | Apache 2.4 HTTPS (TLS 1.2/1.3 + HTTP/2) en `192.168.20.10:443`. |
| `lab/servers/ext-https/` | Servidor HTTPS externo ligero con certificado autofirmado en `203.0.113.10:443`. |
| `lab/clients/` | Imagen *multi-stage* con `curl`, `wget`, `python3` (`requests`), cliente Go (`go-client.go`), `openssl`, `chromium` headless y `tls_profile_client.py`. |
| `scripts/check_network.sh` | Comprueba conectividad HTTPS, PAT, bloqueo Sede↔Delegación y estado de `span0`. |
| `scripts/generate_legit.sh` | Captura 7 PCAPs de tráfico legítimo + perfil anómalo simulado sobre `span0` en `pcaps/legit/`. |
| `scripts/extract_ja4.py` | Extrae `JA4`, `JA4_r`, `JA3`, `JA4S` y `JA4X` (parser ASN.1 DER propio), cura ruido de fondo de Windows, analiza colisiones (`a_b_c`, `b_c`, `b`, `c`) y genera `ja4db.csv` y `summary_report.md`. |
| `fingerprints/ja4db.csv` | Base de huellas curada (formato LF limpio listo para Zeek y Suricata). |
| `pcaps/legit/` | 7 capturas generadas en nuestro laboratorio. |
| `pcaps/malware/` | 3 capturas públicas pasivas (`asyncrat.pcap`, `cobaltstrike.pcap`, `lumma.pcap`), hashes en `SHA256SUMS.txt` y guía ética (`README.md`). **No se ejecuta malware vivo.** |
| `pcaps/ech_quic/` | Reservada para las capturas de QUIC/ECH de la Ampliación. |
| `output/` | Resultados generados: `extracted_flows.csv` (115 flujos) y `summary_report.md` (informe con 4 tablas). |

---

## 5. Resultados reales verificados en el Nivel Mínimo

Resumen de las evidencias obtenidas en `output/summary_report.md` y `fingerprints/ja4db.csv` (**115 `ClientHello`**, **21 huellas JA4 únicas**, **25/25 con `JA4S`**, **10/10 flujos TLS ≤ 1.2 con `JA4X`**):

1. **Resistencia de JA4 frente a la ruptura de JA3 (Chromium):**
   - `06_chromium_sede.pcap`: 10 conexiones TLS → **10 hashes JA3 distintos** frente a **1 único JA4** (`t13d1517h2_8daaf6152771_cb7bf5808d99`).
   - En malware real: `asyncrat.pcap` baja de 11 JA3 a 7 JA4 y `cobaltstrike.pcap` de 14 JA3 a 7 JA4.
2. **JA4 identifica la librería TLS, no la aplicación (colisión Go):**
   - `go_http_deleg` (legítimo): `t13d141000_cbb2034c60b8_e7c285222651`
   - `lumma.pcap` (IPs `91.212.166.19:443` y `91.84.106.132:22789`): `t13i140900_cbb2034c60b8_e7c285222651`
   - Comparten exactamente **`b_c = cbb2034c60b8_e7c285222651`** (ambos usan Go `crypto/tls`); solo los distingue `d` (SNI) vs `i` (IP directa).
3. **Indicadores maliciosos de alta señal:**
   - **AsyncRAT (`asyncrat.pcap`, puerto `3232`):** triplete completo `JA4=t10i060500_4dc025c38c38_950472255fe9` (TLS 1.0, sin SNI, 6 ciphers), `JA4S=t100200_c014_5333cdffa7d9`, `JA4X=c9ed8d15cf91_7022c563de38_0147df7a0c11`.
   - **Lumma (`lumma.pcap`, `fixatmu.pics`):** `t13d201200_2b729b4bf6f3_e24568c0d440` (6 flujos TLS 1.3 sin ALPN).
4. **Diferenciación de certificados mediante `JA4X` (TLS 1.2):**
   - Apache corporativo de Ibertex (`openssl_sclient` TLS 1.2): `2166164053c1_2166164053c1_45d7c2f59ec8`.
   - Servidor externo autofirmado (`custom_tls_ext`): `7d5dbb3783b4_7d5dbb3783b4_ecad00239dd7`.
5. **Curación contra falsos positivos:**
   - De los 87 flujos en PCAPs de infecciones Windows, se separaron `malware` (25), `malware_shared_stack` (34, WinHTTP/Edge compartidos con Windows) y `os_background` (28, telemetría pura de Microsoft/Bing/MSN). Así Zeek y Suricata no dispararán falsas alarmas con tráfico normal de Windows.

---

## 6. Próxima fase · Nivel Ampliación (pendiente de implementar)

1. **Zeek + FoxIO JA4** en `fw-ibertex` (`span0`): carga dinámica de `fingerprints/ja4db.csv` y alertas en tiempo real en `notice.log` (JA4 malicioso + correlación con certificado autofirmado).
2. **Suricata 8 + JA4** en `fw-ibertex` (`span0`): generador automático de reglas `ja4.hash` (TLS + QUIC) y eventos en `eve.json`.
3. **Reinyección segura (`tcprewrite` + `tcpreplay`)** de los PCAPs públicos de malware sobre `span0` con direcciones de Ibertex.
4. **Retos de QUIC y ECH + prueba de evasión:** despliegue de `caddy-h3` (`192.168.20.12`, HTTP/3 sobre QUIC UDP/443), capturas `q13d...`, análisis de ECH y evasión alterando *cipher suites*.
5. **Métricas automáticas:** TPR, FPR, tasa de evasión, latencia de alerta, consumo CPU/RAM y comparativa Zeek vs Suricata.
6. **Entrega final:** memoria (≤ 15 páginas) y vídeo de demostración (≤ 5 minutos).
