# Informe de Ampliación · Detección en tiempo real con Zeek y Suricata, QUIC, ECH y Evasión (Ibertex T6)

- **Fecha de ejecución:** 2026-12-15 20:31 UTC
- **Interfaz monitorizada:** `span0` en `fw-ibertex` (puerto espejo virtual pre-NAT)
- **Eventos observados:** Zeek `ssl.log`=110 / `notice.log`=56 · Suricata `tls`=104 / `quic`=13 / `alert`=24

## 1. Comparativa de detección en tiempo real: Zeek vs Suricata 8

| Métrica | Zeek 7.2 + FoxIO JA4 | Suricata 8.0 (`ja4.hash`) | Notas |
|---|---:|---:|---|
| **TPR (flujos `malware` detectados)** | 25/25 (100.0%) | 20/25 (80.0%) | Reinyección de `asyncrat`, `cobaltstrike` y `lumma` |
| **FPR (falsas alarmas legit + `os_background`)** | 0/56 (0.00%) | 0/56 (0.00%) | Base curada excluyendo telemetría Windows |
| **Latencia mediana de alerta** | 0.19 s | 0.19 s | Desde `tcpreplay` hasta log de alerta |
| **Consumo CPU (reposo/post-carga)** | 0.26% | 0.67% | `docker stats --no-stream` |
| **Consumo RAM** | 102.7MiB / 5.786GiB | 47.81MiB / 5.786GiB | Mismo nodo `fw-ibertex` |

### Desglose por familia de malware (reinyección controlada)

| Captura PCAP | Flujos `malware` esperados | Ruido `os_background` | Alertas Zeek (`JA4_Malware_Match`) | Alertas Suricata (`JA4 Malware`) | Latencia Zeek | Latencia Suricata |
|---|---:|---:|---:|---:|---:|---:|
| `asyncrat.pcap` | 7 | 3 | 7 | 2 | 0.19 s | 0.19 s |
| `cobaltstrike.pcap` | 10 | 25 | 10 | 10 | 0.19 s | 0.19 s |
| `lumma.pcap` | 8 | 0 | 8 | 8 | 0.20 s | 0.20 s |

> **Hallazgo técnico en AsyncRAT (TLS 1.0, puerto 3232):** Zeek (plugin oficial FoxIO) detecta **7/7 (100%)** mientras que Suricata 8.0.9 detecta **2/7** (solo los flujos TLS 1.3). Al inspeccionar `eve.json`, Suricata calcula `t10i060500_4dc025c38c38_1a3805c3aa63` frente al `..._950472255fe9` de FoxIO/`tshark`/`ja4db.csv`: cuando falta la extensión `13` (`signature_algorithms`, típico en TLS 1.0), Suricata 8 añade un guion bajo final antes del SHA-256 (`sha256("000a,000b,0017,0023,ff01_")[:12] == 1a3805c3aa63` vs `sha256("000a,000b,0017,0023,ff01")[:12] == 950472255fe9` en FoxIO). Este matiz de interoperabilidad explica la diferencia de TPR (100% vs 80%) y demuestra la importancia de validar reglas cruzadas entre motores.

## 2. Detección sobre QUIC / HTTP3 (`caddy-h3`, `192.168.20.12:443`)

- **Eventos QUIC registrados en Suricata (`eve.json` `quic`):** 13 · Alertas `QUIC/HTTP3`: 3
- **Eventos QUIC observados en Zeek (`JA4_QUIC_Observed`):** 3 (huella oficial `q13d0312h3_55b375c5d22e_178839b6cec1` en ambos sensores)

| Origen | Destino | Puerto | SNI | Huella JA4 (QUIC) |
|---|---|---:|---|---|
| `192.168.50.10` | `192.168.20.12` | 443 | `h3.ibertex.local` | `u13d0312h3_55b375c5d22e_178839b6cec1` |

> **Retos de QUIC para la detección:** QUIC cifra tanto las cabeceras de transporte como los payloads HTTP/3 sobre UDP/443 y fragmenta o protege los paquetes *Initial* mediante claves derivadas del *Destination Connection ID* (DCID). Aunque el formato JA4 soporta nativamente QUIC (prefijo `q13d...`), motores de inspección clásicos requieren desencriptación *Initial* específica; Suricata 8 y `tshark` 4.x ya extraen `q13d...` directamente del primer *Initial*, mientras que un análisis tradicional basado únicamente en firmas TCP queda ciego.

## 3. Análisis práctico de ECH (*Encrypted Client Hello*, Go 1.24)

- **Alertas Zeek de certificado autofirmado externo durante fase ECH (`JA4_SelfSigned_External`):** 0

| Origen | Destino | SNI visible en red (outer) | Extensión ECH (`0xfe0d`) | Huella JA4 observada |
|---|---|---|---|---|
| `192.168.50.99` | `203.0.113.20` | `c2-ech.untrusted.local` | No (TLS 1.3 estándar) | `t13d0311h2_55b375c5d22e_e7c285222651` |
| `192.168.50.99` | `203.0.113.20` | `cover.iber-cdn.local` | Sí (`0xfe0d`) | `t13d0309h2_55b375c5d22e_1b8ac57cf182` |
| `192.168.50.99` | `203.0.113.20` | `cover.iber-cdn.local` | Sí (`0xfe0d`) | `t13d0309h2_55b375c5d22e_1b8ac57cf182` |

> **Impacto de ECH sobre JA4+:** En la conexión sin ECH, el sensor ve en claro el dominio real (`c2-ech.untrusted.local`). Con ECH activado, el cliente cifra el `ClientHello` interno y expone en red únicamente un dominio de cobertura (`cover.iber-cdn.local`) junto con la extensión `0xfe0d`. Esto deja ciegos a los NGFW/IDS que filtran por SNI/DNS, pero **no impide el cálculo de JA4** sobre el *outer ClientHello* (aunque la adición de `0xfe0d` altera la parte `c` de extensiones). Además, al ser TLS 1.3 obligatorio en ECH, el certificado del servidor viaja cifrado (`JA4_SelfSigned_External`=0), impidiendo también la inspección pasiva de certificados (`JA4X`).

## 4. Prueba de evasión por mutación de *cipher suites*

- **Escenario (`03_evasion_ciphers.pcap`):** 1 conexión con perfil conocido `tls12-reduced` (presente en `ja4db.csv` como `anomalous_sim`) y 2 conexiones modificando los *cipher suites* (`tls12-alt`) hacia el mismo servidor externo autofirmado (`203.0.113.10`).
- **Suricata (`ja4.hash` exacto):** disparó **1** alerta(s) (detecta el perfil conocido `tls12-reduced`, **evadido en los 2 intentos `tls12-alt` -> tasa de evasión por firma exacta: 100% sobre la variante mutada**).
- **Zeek (`JA4_Anomalous_Match` + `JA4_SelfSigned_External`):** disparó **1** alerta(s) exacta(s) por JA4 y **3** alerta(s) por correlación de certificado autofirmado externo (mitiga parcialmente la evasión en TLS ≤ 1.2).

| Origen | Destino | SNI | Huella JA4 generada |
|---|---|---|---|
| `192.168.50.99` | `203.0.113.10` | `ext.untrusted.local` | `t12d030700_0f9cd282b7f5_e7e480e5a997` |
| `192.168.50.99` | `203.0.113.10` | `ext.untrusted.local` | `t12d040700_d45495e96207_e7e480e5a997` |
| `192.168.50.99` | `203.0.113.10` | `ext.untrusted.local` | `t12d040700_d45495e96207_e7e480e5a997` |
