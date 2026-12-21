# Informe de Ampliación · Detección en tiempo real con Zeek y Suricata, QUIC, ECH y Evasión (Ibertex T6)

- **Fecha de ejecución:** 2026-12-21 09:48 UTC
- **Interfaz monitorizada:** `span0` en `fw-ibertex` (puerto espejo virtual pre-NAT)
- **Eventos observados:** Zeek `ssl.log`=865 / `notice.log`=432 · Suricata `tls`=761 / `quic`=22 / `alert`=152

## 1. Comparativa de detección en tiempo real: Zeek vs Suricata 8

| Métrica | Zeek 7.2 + FoxIO JA4 | Suricata 8.0 (`ja4.hash`) | Notas |
|---|---:|---:|---|
| **TPR (flujos `malware` detectados)** | 157/157 (100.0%) | 146/157 (93.0%) | Reinyección de 10 familias (asyncrat, cobaltstrike, darkgate, icedid, latrodectus, lumma, pikabot, qakbot, sectoprat, socgholish) |
| **FPR (falsas alarmas legit + `os_background`)** | 0/168 (0.00%) | 0/168 (0.00%) | Base curada excluyendo telemetría Windows |
| **Latencia mediana de alerta** | 0.57 s | 0.56 s | Desde `tcpreplay` hasta log de alerta |
| **Consumo CPU (reposo/post-carga)** | 0.62% | 2.72% | `docker stats --no-stream` |
| **Consumo RAM** | 108.6MiB / 7.753GiB | 51.51MiB / 7.753GiB | Mismo nodo `fw-ibertex` |

### Desglose por familia de malware (reinyección controlada)

| Captura PCAP | Flujos `malware` esperados | Ruido `os_background` | Alertas Zeek (`JA4_Malware_Match`) | Alertas Suricata (`JA4 Malware`) | Latencia Zeek | Latencia Suricata |
|---|---:|---:|---:|---:|---:|---:|
| `asyncrat.pcap` | 6 | 2 | 6 | 1 | 0.58 s | 0.59 s |
| `cobaltstrike.pcap` | 0 | 25 | 0 | 0 | — | — |
| `darkgate.pcap` | 1 | 4 | 1 | 1 | 0.57 s | 0.57 s |
| `icedid.pcap` | 0 | 0 | 0 | 0 | — | — |
| `latrodectus.pcap` | 0 | 21 | 0 | 0 | — | — |
| `lumma.pcap` | 8 | 0 | 8 | 8 | 0.54 s | 0.54 s |
| `pikabot.pcap` | 75 | 0 | 75 | 75 | 0.49 s | 0.49 s |
| `qakbot.pcap` | 51 | 88 | 51 | 51 | 0.61 s | 0.61 s |
| `sectoprat.pcap` | 10 | 0 | 10 | 10 | 0.53 s | 0.53 s |
| `socgholish.pcap` | 6 | 0 | 6 | 0 | 0.60 s | — |

> **Hallazgo técnico de interoperabilidad en TLS 1.0 sin extensión `13` (`signature_algorithms`, p. ej. AsyncRAT puerto 3232 y SocGholish puerto 25658):** Zeek (plugin oficial FoxIO) alcanza **157/157 (100.0%)** frente a **146/157 (93.0%)** en Suricata 8.0.9. Al inspeccionar `eve.json`, cuando falta la extensión `signature_algorithms` (típico en TLS 1.0), Suricata 8 añade un guion bajo final antes del SHA-256 de la parte `c` (p. ej. en AsyncRAT `sha256("000a,000b,0017,0023,ff01_")[:12] == 1a3805c3aa63` frente a `sha256("000a,000b,0017,0023,ff01")[:12] == 950472255fe9` en FoxIO/`tshark`/`ja4db.csv`). Este matiz de interoperabilidad explica la brecha de TPR entre ambos motores y subraya la necesidad de validar reglas cruzadas antes de desplegar en producción.

## 2. Detección sobre QUIC / HTTP3 (`caddy-h3`, `192.168.20.12:443`)

- **Eventos QUIC registrados en Suricata (`eve.json` `quic`):** 22 · Alertas `QUIC/HTTP3`: 3
- **Eventos QUIC observados en Zeek (`JA4_QUIC_Observed`):** 3 (huella oficial `q13d0312h3_55b375c5d22e_178839b6cec1` en ambos sensores)

| Origen | Destino | Puerto | SNI | Huella JA4 (QUIC) |
|---|---|---:|---|---|
| `192.168.50.10` | `192.168.20.12` | 443 | `h3.ibertex.local` | `q13d0312h3_55b375c5d22e_178839b6cec1` |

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
