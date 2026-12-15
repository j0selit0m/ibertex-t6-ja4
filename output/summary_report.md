# Informe de extracción y curación JA4/JA4+ (Nivel Mínimo · Ibertex T6)

- **Fecha:** 2026-12-14
- **Flujos ClientHello analizados:** 115
- **Huellas JA4 únicas detectadas:** 21
- **Distribución de flujos por categoría:** `anomalous_sim`=3, `legit`=25, `malware`=25, `malware_shared_stack`=34, `os_background`=28
- **Colisiones exactas (`a_b_c`):** 4 · **Colisiones de librería (`b_c`):** 5

## 1. Base de huellas curada (`fingerprints/ja4db.csv`)

| Categoría | Etiqueta | JA4 | Decodificación (`a`) | JA4S | JA4X | FoxIO JA4DB |
|---|---|---|---|---|---|---|
| `malware` | `asyncrat` | `t10i060500_4dc025c38c38_950472255fe9` | TCP/TLS, TLS 1.0, IP sin SNI, 06 ciphers, 05 exts, ALPN=00 | `t100200_c014_5333cdffa7d9` | `c9ed8d15cf91_7022c563de38_0147df7a0c11` | — |
| `malware` | `asyncrat` | `t13d201000_2b729b4bf6f3_29829a46703f` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 10 exts, ALPN=00 | `t130200_1302_234ea6891581` | `—` | — |
| `malware` | `asyncrat` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t130200_1302_234ea6891581` | `—` | — |
| `malware` | `cobaltstrike` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `lumma` | `t13d201200_2b729b4bf6f3_e24568c0d440` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `lumma` | `t13i140900_cbb2034c60b8_e7c285222651` | TCP/TLS, TLS 1.3, IP sin SNI, 14 ciphers, 09 exts, ALPN=00 | `t130200_1303_a56c5b993250` | `—` | — |
| `anomalous_sim` | `custom_tls_ext` | `t12d030700_0f9cd282b7f5_e7e480e5a997` | TCP/TLS, TLS 1.2, SNI dominio, 03 ciphers, 07 exts, ALPN=00 | `t120400_c030_12a20535f9be` | `7d5dbb3783b4_7d5dbb3783b4_ecad00239dd7` | — |
| `malware_shared_stack` | `asyncrat` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t130200_1301_234ea6891581` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `asyncrat` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t130200_1302_234ea6891581` | `—` | — |
| `malware_shared_stack` | `cobaltstrike` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `cobaltstrike` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `legit` | `chromium_sede` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t130200_1301_a56c5b993250` | `—` | — |
| `legit` | `curl_sede` | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | TCP/TLS, TLS 1.3, SNI dominio, 31 ciphers, 12 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `curl_sede` | `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6` | TCP/TLS, TLS 1.3, IP sin SNI, 31 ciphers, 11 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `go_http_deleg` | `t13d141000_cbb2034c60b8_e7c285222651` | TCP/TLS, TLS 1.3, SNI dominio, 14 ciphers, 10 exts, ALPN=00 | `t130200_1301_a56c5b993250` | `—` | — |
| `legit` | `openssl_sclient_sede` | `t12d280700_d943125447b4_e7e480e5a997` | TCP/TLS, TLS 1.2, SNI dominio, 28 ciphers, 07 exts, ALPN=00 | `t120400_c030_eaf502adc2b6` | `2166164053c1_2166164053c1_45d7c2f59ec8` | — |
| `legit` | `openssl_sclient_sede` | `t13d041000_16476d049b0b_78f1d400d464` | TCP/TLS, TLS 1.3, SNI dominio, 04 ciphers, 10 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `python_requests_sede` | `t13d4312h1_c7886603b240_b26ce05bbdd6` | TCP/TLS, TLS 1.3, SNI dominio, 43 ciphers, 12 exts, ALPN=h1 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `wget_deleg` | `t13d291300_723694b0fccc_899037bd0b8c` | TCP/TLS, TLS 1.3, SNI dominio, 29 ciphers, 13 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `os_background` | `asyncrat` | `t12d180800_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 08 exts, ALPN=00 | `t120300_c030_7b8393cc4720` | `2bab15409345_2166164053c1_68ccbb907075` | — |
| `os_background` | `asyncrat` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t1205h2_c02f_f25e19245303` | `a373a9f83c6b_2bab15409345_2cdf432ec278` | — |
| `os_background` | `cobaltstrike` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 09 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `cobaltstrike` | `t13d1517h2_8daaf6152771_b0da82dd1658` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t130300_1302_0ee26285a86f` | `—` | — |
| `os_background` | `cobaltstrike` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `cobaltstrike` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 13 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |

> **Nota sobre `JA4X` y TLS 1.3:** en TLS 1.3 el mensaje `Certificate` del servidor viaja cifrado, por lo que `JA4X` solo es observable pasivamente en conexiones TLS 1.2 o anteriores (ej. `custom_tls_ext`, `openssl_sclient` TLS 1.2, `asyncrat` TLS 1.0).

## 2. Análisis de colisiones (exactas y por librería TLS)

### 2.1 Colisiones exactas (`a_b_c` idéntico)

| Huella JA4 | Etiquetas | Categorías |
|---|---|---|
| `t13d1516h2_8daaf6152771_02713d6af862` | `asyncrat`, `cobaltstrike` | `malware_shared_stack` |
| `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `asyncrat`, `cobaltstrike` | `os_background` |
| `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `asyncrat`, `cobaltstrike` | `malware` |
| `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `asyncrat`, `cobaltstrike` | `malware_shared_stack` |

### 2.2 Colisiones de librería TLS (`b_c` idéntico — mismos ciphers y extensiones)

| Sub-huella `b_c` | Etiquetas y huellas JA4 que comparten pila TLS |
|---|---|
| `2b729b4bf6f3_9e7b989ebec8` | `asyncrat` [malware] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `asyncrat` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`); `cobaltstrike` [malware] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `cobaltstrike` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`) |
| `4b22cbed5bed_7af1ed941c26` | `asyncrat` [os_background] (`t12d180800_4b22cbed5bed_7af1ed941c26`); `cobaltstrike` [os_background] (`t12d1809h2_4b22cbed5bed_7af1ed941c26`) |
| `8daaf6152771_02713d6af862` | `asyncrat` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`); `cobaltstrike` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`) |
| `8daaf6152771_b1ff8ab2d16f` | `asyncrat` [os_background] (`t13d1517h2_8daaf6152771_b1ff8ab2d16f`); `cobaltstrike` [os_background] (`t13d1517h2_8daaf6152771_b1ff8ab2d16f`) |
| `cbb2034c60b8_e7c285222651` | `go_http_deleg` [legit] (`t13d141000_cbb2034c60b8_e7c285222651`); `lumma` [malware] (`t13i140900_cbb2034c60b8_e7c285222651`) |

### 2.3 Solapamiento parcial entre tráfico legítimo y malware/SO (`b` o `c` compartidos)

| Componente | Hash | Etiquetas implicadas |
|---|---|---|
| ciphers `b` | `8daaf6152771` | `asyncrat` [malware_shared_stack], `asyncrat` [os_background], `chromium_sede` [legit], `cobaltstrike` [malware_shared_stack], `cobaltstrike` [os_background] |
| ciphers `b` | `cbb2034c60b8` | `go_http_deleg` [legit], `lumma` [malware] |
| extensiones `c` | `e7c285222651` | `go_http_deleg` [legit], `lumma` [malware] |
| extensiones `c` | `e7e480e5a997` | `custom_tls_ext` [anomalous_sim], `openssl_sclient_sede` [legit] |

## 3. Estabilidad JA3 vs JA4 por captura (aleatorización de extensiones)

| Captura PCAP | Flujos | JA3 únicos | JA4 únicos | Observación |
|---|---:|---:|---:|---|
| `01_curl_sede.pcap` | 4 | 2 | 2 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |
| `02_python_requests_sede.pcap` | 3 | 1 | 1 | Huella estable |
| `03_wget_deleg.pcap` | 3 | 1 | 1 | Huella estable |
| `04_go_http_deleg.pcap` | 3 | 1 | 1 | Huella estable |
| `05_openssl_sclient_sede.pcap` | 2 | 2 | 2 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |
| `06_chromium_sede.pcap` | 10 | 10 | 1 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `07_custom_tls_ext.pcap` | 3 | 1 | 1 | Huella estable |
| `asyncrat.pcap` | 18 | 11 | 7 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `cobaltstrike.pcap` | 61 | 14 | 7 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `lumma.pcap` | 8 | 2 | 2 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |

## 4. Desglose por captura, categoría curada y SNI

| Captura PCAP | Categoría | Destino (IP:puerto) | SNI | JA4 | JA4S | Flujos |
|---|---|---|---|---|---|---:|
| `01_curl_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 3 |
| `01_curl_sede.pcap` | `legit` | `192.168.20.10:443` | `—` | `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 1 |
| `02_python_requests_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d4312h1_c7886603b240_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 3 |
| `03_wget_deleg.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d291300_723694b0fccc_899037bd0b8c` | `t130200_1302_a56c5b993250` | 3 |
| `04_go_http_deleg.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d141000_cbb2034c60b8_e7c285222651` | `t130200_1301_a56c5b993250` | 3 |
| `05_openssl_sclient_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t12d280700_d943125447b4_e7e480e5a997` | `t120400_c030_eaf502adc2b6` | 1 |
| `05_openssl_sclient_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d041000_16476d049b0b_78f1d400d464` | `t130200_1302_a56c5b993250` | 1 |
| `06_chromium_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `t130200_1301_a56c5b993250` | 10 |
| `07_custom_tls_ext.pcap` | `anomalous_sim` | `203.0.113.10:443` | `ext.untrusted.local` | `t12d030700_0f9cd282b7f5_e7e480e5a997` | `t120400_c030_12a20535f9be` | 3 |
| `asyncrat.pcap` | `malware` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware` | `104.21.44.66:443` | `api.mylnikov.org` | `t13d201000_2b729b4bf6f3_29829a46703f` | `t130200_1302_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware` | `91.134.150.150:3232` | `—` | `t10i060500_4dc025c38c38_950472255fe9` | `t100200_c014_5333cdffa7d9` | 3 |
| `asyncrat.pcap` | `malware` | `91.92.252.234:3232` | `—` | `t10i060500_4dc025c38c38_950472255fe9` | `t100200_c014_5333cdffa7d9` | 2 |
| `asyncrat.pcap` | `malware_shared_stack` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 3 |
| `asyncrat.pcap` | `malware_shared_stack` | `13.107.6.158:443` | `business.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `52.153.155.231:443` | `api.edgeoffer.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `asyncrat.pcap` | `os_background` | `162.125.8.15:443` | `dl.dropboxusercontent.com` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t1205h2_c02f_f25e19245303` | 1 |
| `asyncrat.pcap` | `os_background` | `20.42.65.92:443` | `watson.events.data.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `asyncrat.pcap` | `os_background` | `23.34.82.70:443` | `bzib.nelreports.net` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t130200_1302_a56c5b993250` | 1 |
| `cobaltstrike.pcap` | `malware` | `104.26.12.205:443` | `api.ipify.org` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `cobaltstrike.pcap` | `malware` | `149.154.167.99:443` | `t.me` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 9 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `13.107.3.254:443` | `s-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `13.107.42.254:443` | `l-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `131.253.33.203:443` | `api.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `131.253.33.254:443` | `a-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `20.194.51.173:443` | `6a1dec63ee4eff7cb2935f0df790f4df.azr.footprintdns.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `20.60.153.193:443` | `weathermapdata.blob.core.windows.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t120300_c030_09f674154ab3` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `204.79.197.200:443` | `www.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `srtb.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `windows.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `www.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `23.223.242.16:443` | `assets.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.28.12:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.28.23:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.29.12:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.29.15:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 4 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.29.5:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `40.126.7.32:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `cobaltstrike.pcap` | `os_background` | `13.107.18.254:443` | `k-ring.msedge.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `os_background` | `13.89.178.27:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `131.253.33.200:443` | `www.bing.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 2 |
| `cobaltstrike.pcap` | `os_background` | `131.253.33.203:443` | `api.msn.com` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `os_background` | `131.253.33.203:443` | `windows.msn.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `os_background` | `20.189.173.15:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `20.189.173.15:443` | `v20.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `20.189.173.4:443` | `browser.pipe.aria.microsoft.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130200_1302_a56c5b993250` | 4 |
| `cobaltstrike.pcap` | `os_background` | `204.79.197.203:443` | `windows.msn.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `os_background` | `204.79.197.222:443` | `fp.msedge.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 2 |
| `cobaltstrike.pcap` | `os_background` | `23.205.110.133:443` | `th.bing.com` | `t13d1517h2_8daaf6152771_b0da82dd1658` | `t130300_1302_0ee26285a86f` | 1 |
| `cobaltstrike.pcap` | `os_background` | `23.205.110.133:443` | `th.bing.com` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t130200_1302_a56c5b993250` | 1 |
| `cobaltstrike.pcap` | `os_background` | `23.223.242.9:443` | `assets.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `cobaltstrike.pcap` | `os_background` | `4.150.240.254:443` | `arm-ring.msedge.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `os_background` | `51.105.71.137:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `51.105.71.137:443` | `v20.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `52.167.17.97:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `52.167.249.196:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `cobaltstrike.pcap` | `os_background` | `52.191.219.104:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 2 |
| `lumma.pcap` | `malware` | `164.90.129.126:443` | `fixatmu.pics` | `t13d201200_2b729b4bf6f3_e24568c0d440` | `t130200_1302_a56c5b993250` | 6 |
| `lumma.pcap` | `malware` | `91.212.166.19:443` | `—` | `t13i140900_cbb2034c60b8_e7c285222651` | `t130200_1303_a56c5b993250` | 1 |
| `lumma.pcap` | `malware` | `91.84.106.132:22789` | `—` | `t13i140900_cbb2034c60b8_e7c285222651` | `t130200_1303_a56c5b993250` | 1 |
