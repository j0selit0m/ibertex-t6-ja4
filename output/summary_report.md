# Informe de extracción y curación JA4/JA4+ (Nivel Mínimo · Ibertex T6)

- **Fecha:** 2026-12-21
- **Flujos ClientHello analizados:** 919
- **Huellas JA4 únicas detectadas:** 33
- **Distribución de flujos por categoría:** `anomalous_sim`=3, `legit`=25, `malware`=157, `malware_shared_stack`=594, `os_background`=140
- **Colisiones exactas (`a_b_c`):** 14 · **Colisiones de librería (`b_c`):** 10

## 1. Base de huellas curada (`fingerprints/ja4db.csv`)

| Categoría | Etiqueta | JA4 | Decodificación (`a`) | JA4S | JA4X | FoxIO JA4DB |
|---|---|---|---|---|---|---|
| `malware` | `asyncrat` | `t10i060500_4dc025c38c38_950472255fe9` | TCP/TLS, TLS 1.0, IP sin SNI, 06 ciphers, 05 exts, ALPN=00 | `t100200_c014_5333cdffa7d9` | `c9ed8d15cf91_7022c563de38_0147df7a0c11` | — |
| `malware` | `asyncrat` | `t13d201000_2b729b4bf6f3_29829a46703f` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 10 exts, ALPN=00 | `t130200_1302_234ea6891581` | `—` | — |
| `malware` | `darkgate` | `t13d201000_2b729b4bf6f3_29829a46703f` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 10 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `lumma` | `t13d201200_2b729b4bf6f3_e24568c0d440` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `lumma` | `t13i140900_cbb2034c60b8_e7c285222651` | TCP/TLS, TLS 1.3, IP sin SNI, 14 ciphers, 09 exts, ALPN=00 | `t130200_1303_a56c5b993250` | `—` | — |
| `malware` | `pikabot` | `t12i190700_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, IP sin SNI, 19 ciphers, 07 exts, ALPN=00 | `t120400_c030_12a20535f9be` | `1a59268f55e5_1a59268f55e5_795797892f9c` | — |
| `malware` | `qakbot` | `t13i201000_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, IP sin SNI, 20 ciphers, 10 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `qakbot` | `t13i201100_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, IP sin SNI, 20 ciphers, 11 exts, ALPN=00 | `t130300_1302_0ee26285a86f` | `—` | — |
| `malware` | `sectoprat` | `t13d201200_2b729b4bf6f3_e24568c0d440` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware` | `socgholish` | `t10i070500_c50f5591e341_950472255fe9` | TCP/TLS, TLS 1.0, IP sin SNI, 07 ciphers, 05 exts, ALPN=00 | `t100200_c014_5333cdffa7d9` | `7022c563de38_7022c563de38_0147df7a0c11` | — |
| `anomalous_sim` | `custom_tls_ext` | `t12d030700_0f9cd282b7f5_e7e480e5a997` | TCP/TLS, TLS 1.2, SNI dominio, 03 ciphers, 07 exts, ALPN=00 | `t120400_c030_12a20535f9be` | `7d5dbb3783b4_7d5dbb3783b4_ecad00239dd7` | — |
| `malware_shared_stack` | `asyncrat` | `t12d180800_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 08 exts, ALPN=00 | `t120300_c030_7b8393cc4720` | `2bab15409345_2166164053c1_68ccbb907075` | — |
| `malware_shared_stack` | `asyncrat` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t130200_1301_234ea6891581` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `asyncrat` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t130200_1302_234ea6891581` | `—` | — |
| `malware_shared_stack` | `asyncrat` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t130200_1302_234ea6891581` | `—` | — |
| `malware_shared_stack` | `cobaltstrike` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `cobaltstrike` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `malware_shared_stack` | `cobaltstrike` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `darkgate` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `darkgate` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t1204h2_c030_47a7b74a77ff` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `icedid` | `t12d190800_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 19 ciphers, 08 exts, ALPN=00 | `t120500_c030_45145cc9ca06` | `96a6439c8f5c_96a6439c8f5c_795797892f9c` | — |
| `malware_shared_stack` | `icedid` | `t12d1909h2_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 19 ciphers, 09 exts, ALPN=h2 | `t120200_c030_5333cdffa7d9` | `2bab15409345_2166164053c1_3eafa51066a6` | — |
| `malware_shared_stack` | `icedid` | `t12d210700_76e208dd3e22_2dae41c691ec` | TCP/TLS, TLS 1.2, SNI dominio, 21 ciphers, 07 exts, ALPN=00 | `t120500_c030_45145cc9ca06` | `96a6439c8f5c_96a6439c8f5c_795797892f9c` | — |
| `malware_shared_stack` | `latrodectus` | `t12d180800_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 08 exts, ALPN=00 | `t120300_c030_09f674154ab3` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `latrodectus` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `latrodectus` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `96a6439c8f5c_96a6439c8f5c_795797892f9c` | — |
| `malware_shared_stack` | `latrodectus` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=00 | `t130300_1302_0ee26285a86f` | `—` | — |
| `malware_shared_stack` | `latrodectus` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t120400_c030_4e8089b08790` | `a373a9f83c6b_2bab15409345_2cdf432ec278` | — |
| `malware_shared_stack` | `pikabot` | `t12d190800_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 19 ciphers, 08 exts, ALPN=00 | `t120300_c030_09f674154ab3` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `pikabot` | `t12d1909h2_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 19 ciphers, 09 exts, ALPN=h2 | `t120300_c030_09f674154ab3` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `pikabot` | `t12d210700_76e208dd3e22_2dae41c691ec` | TCP/TLS, TLS 1.2, SNI dominio, 21 ciphers, 07 exts, ALPN=00 | `t120400_c02c_eaf502adc2b6` | `a373a9f83c6b_7022c563de38_821a8ec155c6` | — |
| `malware_shared_stack` | `qakbot` | `t12d180800_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 08 exts, ALPN=00 | `t120300_c030_09f674154ab3` | `a373a9f83c6b_7022c563de38_0ce9ea683d50` | — |
| `malware_shared_stack` | `qakbot` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 11 exts, ALPN=00 | `t120200_c02f_ec53b3cc8a64` | `14f85a9f494d_2bab15409345_7ca350afcc17` | — |
| `malware_shared_stack` | `qakbot` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=00 | `t130200_1301_a56c5b993250` | `—` | — |
| `malware_shared_stack` | `qakbot` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 12 exts, ALPN=h2 | `t1205h2_c030_015e35fdd027` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `malware_shared_stack` | `socgholish` | `t12d190800_d83cc789557e_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 19 ciphers, 08 exts, ALPN=00 | `t120500_c02c_45145cc9ca06` | `a373a9f83c6b_7022c563de38_a7d8059b5276` | — |
| `malware_shared_stack` | `socgholish` | `t12d210700_76e208dd3e22_2dae41c691ec` | TCP/TLS, TLS 1.2, SNI dominio, 21 ciphers, 07 exts, ALPN=00 | `t120500_c02f_b508675693ed` | `a373a9f83c6b_7022c563de38_2e3757343cb0` | — |
| `malware_shared_stack` | `socgholish` | `t13d1516h2_8daaf6152771_02713d6af862` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 16 exts, ALPN=h2 | `t1207h2_c02f_cf25e267ce22` | `a373a9f83c6b_7022c563de38_821a8ec155c6` | — |
| `legit` | `chromium_sede` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t130200_1301_a56c5b993250` | `—` | — |
| `legit` | `curl_sede` | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | TCP/TLS, TLS 1.3, SNI dominio, 31 ciphers, 12 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `curl_sede` | `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6` | TCP/TLS, TLS 1.3, IP sin SNI, 31 ciphers, 11 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `go_http_deleg` | `t13d131000_f57a46bbacb6_e7c285222651` | TCP/TLS, TLS 1.3, SNI dominio, 13 ciphers, 10 exts, ALPN=00 | `t130200_1301_a56c5b993250` | `—` | — |
| `legit` | `openssl_sclient_sede` | `t12d280700_d943125447b4_e7e480e5a997` | TCP/TLS, TLS 1.2, SNI dominio, 28 ciphers, 07 exts, ALPN=00 | `t120400_c030_eaf502adc2b6` | `2166164053c1_2166164053c1_45d7c2f59ec8` | — |
| `legit` | `openssl_sclient_sede` | `t13d041000_16476d049b0b_78f1d400d464` | TCP/TLS, TLS 1.3, SNI dominio, 04 ciphers, 10 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `python_requests_sede` | `t13d4312h1_c7886603b240_b26ce05bbdd6` | TCP/TLS, TLS 1.3, SNI dominio, 43 ciphers, 12 exts, ALPN=h1 | `t130200_1302_a56c5b993250` | `—` | — |
| `legit` | `wget_deleg` | `t13d291300_723694b0fccc_899037bd0b8c` | TCP/TLS, TLS 1.3, SNI dominio, 29 ciphers, 13 exts, ALPN=00 | `t130200_1302_a56c5b993250` | `—` | — |
| `os_background` | `asyncrat` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t1205h2_c02f_f25e19245303` | `a373a9f83c6b_2bab15409345_2cdf432ec278` | — |
| `os_background` | `cobaltstrike` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 09 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `cobaltstrike` | `t13d1517h2_8daaf6152771_b0da82dd1658` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t130300_1302_0ee26285a86f` | `—` | — |
| `os_background` | `cobaltstrike` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | TCP/TLS, TLS 1.3, SNI dominio, 15 ciphers, 17 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `cobaltstrike` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 13 exts, ALPN=h2 | `t130200_1302_a56c5b993250` | `—` | — |
| `os_background` | `darkgate` | `q13d0311h3_55b375c5d22e_5a1f323ef56d` | QUIC, TLS 1.3, SNI dominio, 03 ciphers, 11 exts, ALPN=h3 | `—` | `—` | — |
| `os_background` | `darkgate` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 09 exts, ALPN=h2 | `t1204h2_c030_b252f78b95f6` | `2bab15409345_2166164053c1_68ccbb907075` | — |
| `os_background` | `darkgate` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 13 exts, ALPN=h2 | `t130300_1302_0ee26285a86f` | `—` | — |
| `os_background` | `latrodectus` | `q13d0311h3_55b375c5d22e_5a1f323ef56d` | QUIC, TLS 1.3, SNI dominio, 03 ciphers, 11 exts, ALPN=h3 | `—` | `—` | — |
| `os_background` | `latrodectus` | `t12d180700_4b22cbed5bed_2dae41c691ec` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 07 exts, ALPN=00 | `t120200_c030_5333cdffa7d9` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `latrodectus` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 09 exts, ALPN=h2 | `t1204h2_c030_b252f78b95f6` | `2bab15409345_2166164053c1_3eafa51066a6` | — |
| `os_background` | `latrodectus` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 13 exts, ALPN=h2 | `t130300_1302_0ee26285a86f` | `—` | — |
| `os_background` | `qakbot` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | TCP/TLS, TLS 1.2, SNI dominio, 18 ciphers, 09 exts, ALPN=h2 | `t120300_c030_7b8393cc4720` | `2bab15409345_2166164053c1_68ccbb907075` | — |
| `os_background` | `qakbot` | `t13d1615h2_e72c3b3287f1_f37e75b10bcc` | TCP/TLS, TLS 1.3, SNI dominio, 16 ciphers, 15 exts, ALPN=h2 | `t1202h1_c02b_87b1562aab70` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `qakbot` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | TCP/TLS, TLS 1.3, SNI dominio, 16 ciphers, 16 exts, ALPN=h2 | `t1206h2_c030_044dc9b3196d` | `a373a9f83c6b_2bab15409345_0f2217ba412e` | — |
| `os_background` | `qakbot` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | TCP/TLS, TLS 1.3, SNI dominio, 20 ciphers, 13 exts, ALPN=h2 | `t130300_1302_0ee26285a86f` | `—` | — |

> **Nota sobre `JA4X` y TLS 1.3:** en TLS 1.3 el mensaje `Certificate` del servidor viaja cifrado, por lo que `JA4X` solo es observable pasivamente en conexiones TLS 1.2 o anteriores (ej. `custom_tls_ext`, `openssl_sclient` TLS 1.2, `asyncrat` TLS 1.0).

## 2. Análisis de colisiones (exactas y por librería TLS)

### 2.1 Colisiones exactas (`a_b_c` idéntico)

| Huella JA4 | Etiquetas | Categorías |
|---|---|---|
| `q13d0311h3_55b375c5d22e_5a1f323ef56d` | `darkgate`, `latrodectus` | `os_background` |
| `t12d180800_4b22cbed5bed_7af1ed941c26` | `asyncrat`, `latrodectus`, `qakbot` | `malware_shared_stack` |
| `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `cobaltstrike`, `darkgate`, `latrodectus`, `qakbot` | `os_background` |
| `t12d190800_d83cc789557e_7af1ed941c26` | `icedid`, `pikabot`, `socgholish` | `malware_shared_stack` |
| `t12d1909h2_d83cc789557e_7af1ed941c26` | `icedid`, `pikabot` | `malware_shared_stack` |
| `t12d210700_76e208dd3e22_2dae41c691ec` | `icedid`, `pikabot`, `socgholish` | `malware_shared_stack` |
| `t13d1516h2_8daaf6152771_02713d6af862` | `asyncrat`, `cobaltstrike`, `darkgate`, `latrodectus`, `socgholish` | `malware_shared_stack` |
| `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `asyncrat`, `cobaltstrike` | `os_background` |
| `t13d201000_2b729b4bf6f3_29829a46703f` | `asyncrat`, `darkgate` | `malware` |
| `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `asyncrat`, `cobaltstrike`, `latrodectus`, `qakbot` | `malware_shared_stack` |
| `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `latrodectus`, `qakbot` | `malware_shared_stack` |
| `t13d201200_2b729b4bf6f3_e24568c0d440` | `lumma`, `sectoprat` | `malware` |
| `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `asyncrat`, `cobaltstrike`, `darkgate`, `latrodectus`, `qakbot` | `malware_shared_stack` |
| `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `cobaltstrike`, `darkgate`, `latrodectus`, `qakbot` | `os_background` |

### 2.2 Colisiones de librería TLS (`b_c` idéntico — mismos ciphers y extensiones)

| Sub-huella `b_c` | Etiquetas y huellas JA4 que comparten pila TLS |
|---|---|
| `2b729b4bf6f3_29829a46703f` | `asyncrat` [malware] (`t13d201000_2b729b4bf6f3_29829a46703f`); `darkgate` [malware] (`t13d201000_2b729b4bf6f3_29829a46703f`) |
| `2b729b4bf6f3_2e4f304f1f45` | `cobaltstrike` [os_background] (`t13d2013h2_2b729b4bf6f3_2e4f304f1f45`); `darkgate` [os_background] (`t13d2013h2_2b729b4bf6f3_2e4f304f1f45`); `latrodectus` [malware_shared_stack] (`t13d201200_2b729b4bf6f3_2e4f304f1f45`); `latrodectus` [os_background] (`t13d2013h2_2b729b4bf6f3_2e4f304f1f45`); `qakbot` [malware] (`t13i201100_2b729b4bf6f3_2e4f304f1f45`); `qakbot` [malware_shared_stack] (`t13d201200_2b729b4bf6f3_2e4f304f1f45`); `qakbot` [os_background] (`t13d2013h2_2b729b4bf6f3_2e4f304f1f45`) |
| `2b729b4bf6f3_9e7b989ebec8` | `asyncrat` [malware_shared_stack] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `asyncrat` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`); `cobaltstrike` [malware_shared_stack] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `cobaltstrike` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`); `darkgate` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`); `latrodectus` [malware_shared_stack] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `latrodectus` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`); `qakbot` [malware] (`t13i201000_2b729b4bf6f3_9e7b989ebec8`); `qakbot` [malware_shared_stack] (`t13d201100_2b729b4bf6f3_9e7b989ebec8`); `qakbot` [malware_shared_stack] (`t13d2012h2_2b729b4bf6f3_9e7b989ebec8`) |
| `2b729b4bf6f3_e24568c0d440` | `lumma` [malware] (`t13d201200_2b729b4bf6f3_e24568c0d440`); `sectoprat` [malware] (`t13d201200_2b729b4bf6f3_e24568c0d440`) |
| `4b22cbed5bed_7af1ed941c26` | `asyncrat` [malware_shared_stack] (`t12d180800_4b22cbed5bed_7af1ed941c26`); `cobaltstrike` [os_background] (`t12d1809h2_4b22cbed5bed_7af1ed941c26`); `darkgate` [os_background] (`t12d1809h2_4b22cbed5bed_7af1ed941c26`); `latrodectus` [malware_shared_stack] (`t12d180800_4b22cbed5bed_7af1ed941c26`); `latrodectus` [os_background] (`t12d1809h2_4b22cbed5bed_7af1ed941c26`); `qakbot` [malware_shared_stack] (`t12d180800_4b22cbed5bed_7af1ed941c26`); `qakbot` [os_background] (`t12d1809h2_4b22cbed5bed_7af1ed941c26`) |
| `55b375c5d22e_5a1f323ef56d` | `darkgate` [os_background] (`q13d0311h3_55b375c5d22e_5a1f323ef56d`); `latrodectus` [os_background] (`q13d0311h3_55b375c5d22e_5a1f323ef56d`) |
| `76e208dd3e22_2dae41c691ec` | `icedid` [malware_shared_stack] (`t12d210700_76e208dd3e22_2dae41c691ec`); `pikabot` [malware_shared_stack] (`t12d210700_76e208dd3e22_2dae41c691ec`); `socgholish` [malware_shared_stack] (`t12d210700_76e208dd3e22_2dae41c691ec`) |
| `8daaf6152771_02713d6af862` | `asyncrat` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`); `cobaltstrike` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`); `darkgate` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`); `latrodectus` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`); `socgholish` [malware_shared_stack] (`t13d1516h2_8daaf6152771_02713d6af862`) |
| `8daaf6152771_b1ff8ab2d16f` | `asyncrat` [os_background] (`t13d1517h2_8daaf6152771_b1ff8ab2d16f`); `cobaltstrike` [os_background] (`t13d1517h2_8daaf6152771_b1ff8ab2d16f`) |
| `d83cc789557e_7af1ed941c26` | `icedid` [malware_shared_stack] (`t12d190800_d83cc789557e_7af1ed941c26`); `icedid` [malware_shared_stack] (`t12d1909h2_d83cc789557e_7af1ed941c26`); `pikabot` [malware] (`t12i190700_d83cc789557e_7af1ed941c26`); `pikabot` [malware_shared_stack] (`t12d190800_d83cc789557e_7af1ed941c26`); `pikabot` [malware_shared_stack] (`t12d1909h2_d83cc789557e_7af1ed941c26`); `socgholish` [malware_shared_stack] (`t12d190800_d83cc789557e_7af1ed941c26`) |

### 2.3 Solapamiento parcial entre tráfico legítimo y malware/SO (`b` o `c` compartidos)

| Componente | Hash | Etiquetas implicadas |
|---|---|---|
| ciphers `b` | `8daaf6152771` | `asyncrat` [malware_shared_stack], `asyncrat` [os_background], `chromium_sede` [legit], `cobaltstrike` [malware_shared_stack], `cobaltstrike` [os_background], `darkgate` [malware_shared_stack], `latrodectus` [malware_shared_stack], `socgholish` [malware_shared_stack] |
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
| `darkgate.pcap` | 14 | 13 | 6 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `icedid.pcap` | 38 | 3 | 3 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |
| `latrodectus.pcap` | 292 | 66 | 9 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `lumma.pcap` | 8 | 2 | 2 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |
| `pikabot.pcap` | 171 | 4 | 4 | Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3) |
| `qakbot.pcap` | 268 | 49 | 10 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |
| `sectoprat.pcap` | 10 | 1 | 1 | Huella estable |
| `socgholish.pcap` | 11 | 7 | 4 | JA3 cambia por aleatorización de extensiones; JA4 permanece estable |

## 4. Desglose por captura, categoría curada y SNI

| Captura PCAP | Categoría | Destino (IP:puerto) | SNI | JA4 | JA4S | Flujos |
|---|---|---|---|---|---|---:|
| `01_curl_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 3 |
| `01_curl_sede.pcap` | `legit` | `192.168.20.10:443` | `—` | `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 1 |
| `02_python_requests_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d4312h1_c7886603b240_b26ce05bbdd6` | `t130200_1302_a56c5b993250` | 3 |
| `03_wget_deleg.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d291300_723694b0fccc_899037bd0b8c` | `t130200_1302_a56c5b993250` | 3 |
| `04_go_http_deleg.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d131000_f57a46bbacb6_e7c285222651` | `t130200_1301_a56c5b993250` | 3 |
| `05_openssl_sclient_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t12d280700_d943125447b4_e7e480e5a997` | `t120400_c030_eaf502adc2b6` | 1 |
| `05_openssl_sclient_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d041000_16476d049b0b_78f1d400d464` | `t130200_1302_a56c5b993250` | 1 |
| `06_chromium_sede.pcap` | `legit` | `192.168.20.10:443` | `web.ibertex.local` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `t130200_1301_a56c5b993250` | 10 |
| `07_custom_tls_ext.pcap` | `anomalous_sim` | `203.0.113.10:443` | `ext.untrusted.local` | `t12d030700_0f9cd282b7f5_e7e480e5a997` | `t120400_c030_12a20535f9be` | 3 |
| `asyncrat.pcap` | `malware` | `104.21.44.66:443` | `api.mylnikov.org` | `t13d201000_2b729b4bf6f3_29829a46703f` | `t130200_1302_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware` | `91.134.150.150:3232` | `—` | `t10i060500_4dc025c38c38_950472255fe9` | `t100200_c014_5333cdffa7d9` | 3 |
| `asyncrat.pcap` | `malware` | `91.92.252.234:3232` | `—` | `t10i060500_4dc025c38c38_950472255fe9` | `t100200_c014_5333cdffa7d9` | 2 |
| `asyncrat.pcap` | `malware_shared_stack` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `104.17.123.55:443` | `sunshine-bizrate-inc-software.trycloudflare.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 3 |
| `asyncrat.pcap` | `malware_shared_stack` | `13.107.6.158:443` | `business.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `20.42.65.92:443` | `watson.events.data.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `asyncrat.pcap` | `malware_shared_stack` | `52.153.155.231:443` | `api.edgeoffer.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `asyncrat.pcap` | `os_background` | `162.125.8.15:443` | `dl.dropboxusercontent.com` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t1205h2_c02f_f25e19245303` | 1 |
| `asyncrat.pcap` | `os_background` | `23.34.82.70:443` | `bzib.nelreports.net` | `t13d1517h2_8daaf6152771_b1ff8ab2d16f` | `t130200_1302_a56c5b993250` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `104.26.12.205:443` | `api.ipify.org` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `13.107.3.254:443` | `s-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `13.107.42.254:443` | `l-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `131.253.33.203:443` | `api.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `131.253.33.254:443` | `a-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `cobaltstrike.pcap` | `malware_shared_stack` | `149.154.167.99:443` | `t.me` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 9 |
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
| `darkgate.pcap` | `malware` | `104.154.143.100:443` | `www.rockcreekdds.com` | `t13d201000_2b729b4bf6f3_29829a46703f` | `t130200_1302_a56c5b993250` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `20.96.153.111:443` | `fd.api.iris.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `api.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `srtb.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `windows.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `www.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `23.205.110.136:443` | `th.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `23.205.110.59:443` | `img-s-msn-com.akamaized.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `darkgate.pcap` | `malware_shared_stack` | `23.223.31.13:443` | `assets.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `darkgate.pcap` | `os_background` | `104.208.16.95:443` | `v20.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `darkgate.pcap` | `os_background` | `23.205.110.136:443` | `th.bing.com` | `q13d0311h3_55b375c5d22e_5a1f323ef56d` | `—` | 1 |
| `darkgate.pcap` | `os_background` | `23.223.31.38:443` | `assets.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `darkgate.pcap` | `os_background` | `51.104.15.253:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `13.107.246.66:443` | `maps.windows.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_46cf7c3c6b8f` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `13.107.42.16:443` | `config.edge.skype.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_044dc9b3196d` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `13.89.178.27:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 4 |
| `icedid.pcap` | `malware_shared_stack` | `13.89.179.9:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `13.89.179.9:443` | `v20.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `162.33.179.136:443` | `asleytomafa.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120500_c030_45145cc9ca06` | 6 |
| `icedid.pcap` | `malware_shared_stack` | `20.106.86.13:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `20.3.187.198:443` | `fe3cr.delivery.mp.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c02c_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `20.99.185.48:443` | `fd.api.iris.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `23.102.129.60:443` | `msedge.api.cdp.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120200_c030_5333cdffa7d9` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `23.198.7.180:443` | `www.bing.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c02c_9bd66850b8f2` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `23.199.164.65:443` | `storecatalogrevocation.storequality.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h1_c030_9bd66850b8f2` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `23.208.128.66:443` | `disc801.prod.do.dsp.mp.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h1_c030_9bd66850b8f2` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `23.96.180.189:443` | `fd.api.iris.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `40.126.29.9:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120400_c030_4e8089b08790` | 2 |
| `icedid.pcap` | `malware_shared_stack` | `40.91.73.169:443` | `array809.prod.do.dsp.mp.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 2 |
| `icedid.pcap` | `malware_shared_stack` | `45.61.136.22:443` | `brojizuza.com` | `t12d210700_76e208dd3e22_2dae41c691ec` | `t120500_c030_45145cc9ca06` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `45.61.137.225:443` | `manjuskploman.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120500_c030_45145cc9ca06` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `45.61.137.225:443` | `manjuskploman.com` | `t12d210700_76e208dd3e22_2dae41c691ec` | `t120500_c030_45145cc9ca06` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `45.61.139.232:443` | `qousahaff.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120500_c030_45145cc9ca06` | 3 |
| `icedid.pcap` | `malware_shared_stack` | `52.137.108.250:443` | `licensing.mp.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c02f_f25e19245303` | 4 |
| `icedid.pcap` | `malware_shared_stack` | `52.182.143.209:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `icedid.pcap` | `malware_shared_stack` | `52.182.143.211:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `104.129.20.167:443` | `meakdgahup.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120200_c030_ec53b3cc8a64` | 4 |
| `latrodectus.pcap` | `malware_shared_stack` | `104.129.20.167:443` | `meakdgahup.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120500_c030_45145cc9ca06` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `104.129.20.167:443` | `meakdgahup.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_536640354c12` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `104.208.16.88:443` | `mobile.events.data.microsoft.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130200_1302_a56c5b993250` | 6 |
| `latrodectus.pcap` | `malware_shared_stack` | `104.67.201.142:443` | `storecatalogrevocation.storequality.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h1_c030_a6bc814040bb` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.136.254:443` | `spo-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.18.254:443` | `k-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.21.237:443` | `c.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.21.239:443` | `edge.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 3 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.51:443` | `edge-consumer-static.azureedge.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.51:443` | `edge-mobile-static.azureedge.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.51:443` | `edgeassetservice.azureedge.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 6 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.51:443` | `wallet-static.azureedge.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.51:443` | `xpaycdn.azureedge.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.246.57:443` | `fp-afd.azureedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.42.16:443` | `config.edge.skype.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.6.158:443` | `business.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.107.6.254:443` | `b-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `13.89.178.26:443` | `browser.events.data.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.113.138:443` | `clients2.google.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.113.94:443` | `www.gstatic.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 3 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.114.84:443` | `accounts.google.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.114.94:443` | `clientservices.googleapis.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.114.95:443` | `translate.googleapis.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.115.113:443` | `apis.google.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.250.115.139:443` | `play.google.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.251.116.104:443` | `www.google.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 3 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.251.116.132:443` | `clients2.googleusercontent.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.251.116.94:443` | `update.googleapis.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.251.116.94:443` | `update.googleapis.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `142.251.116.95:443` | `optimizationguide-pa.googleapis.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_234ea6891581` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `151.101.180.81:443` | `account.bbc.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `151.101.181.140:443` | `www.reddit.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `152.195.19.97:443` | `msedgeextensions.sf.tlu.dl.delivery.mp.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `18.161.170.87:443` | `sb.scorecardresearch.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1301_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `184.174.96.179:443` | `finjuiceer.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120200_c030_ec53b3cc8a64` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `184.174.96.179:443` | `finjuiceer.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120500_c030_45145cc9ca06` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `184.174.96.179:443` | `finjuiceer.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_536640354c12` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `198.244.224.83:443` | `riscoarchez.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_536640354c12` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `20.125.209.212:443` | `c.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1204h2_c02f_47a7b74a77ff` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `20.3.1.41:443` | `licensing.mp.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1204h2_c030_4025623ad74d` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `20.42.65.85:443` | `browser.pipe.aria.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `20.75.60.91:443` | `arc.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `20.96.153.111:443` | `fd.api.iris.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1204h2_c030_47a7b74a77ff` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `api.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `ntp.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `srtb.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `windows.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `www.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 4 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.222:443` | `fp.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.237:443` | `c.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c030_044dc9b3196d` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.11.231.163:443` | `assets.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.11.231.178:443` | `assets.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.11.231.187:443` | `ow1.res.office365.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.192.223.177:443` | `www.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.196.11.29:443` | `img-s-msn-com.akamaized.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.221.22.44:443` | `r.bing.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.221.22.46:443` | `th.bing.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.221.24.71:443` | `www.bing.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.36.217.194:443` | `img-s-msn-com.akamaized.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `23.45.235.203:443` | `assets.msn.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 5 |
| `latrodectus.pcap` | `malware_shared_stack` | `40.126.28.13:443` | `login.live.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `40.126.28.14:443` | `login.live.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `40.126.29.14:443` | `login.live.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `51.116.253.168:443` | `mobile.events.data.microsoft.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130200_1302_a56c5b993250` | 6 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.109.20.38:443` | `officeclient.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.113.194.132:443` | `ecs.office.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120500_c030_fc2f84b53bab` | 1 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.113.194.132:443` | `ecs.office.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130200_1302_a56c5b993250` | 10 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.113.194.132:443` | `ecs.office.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.113.196.254:443` | `teams-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `52.153.155.231:443` | `api.edgeoffer.microsoft.com` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 2 |
| `latrodectus.pcap` | `malware_shared_stack` | `74.119.194.126:443` | `bibidj.biz` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 15 |
| `latrodectus.pcap` | `malware_shared_stack` | `74.119.194.126:443` | `bibidj.biz` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 32 |
| `latrodectus.pcap` | `malware_shared_stack` | `94.232.249.102:443` | `barsman.biz` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 14 |
| `latrodectus.pcap` | `malware_shared_stack` | `94.232.249.102:443` | `barsman.biz` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 28 |
| `latrodectus.pcap` | `malware_shared_stack` | `94.232.249.103:443` | `garunt.biz` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 12 |
| `latrodectus.pcap` | `malware_shared_stack` | `94.232.249.103:443` | `garunt.biz` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 29 |
| `latrodectus.pcap` | `malware_shared_stack` | `96.7.225.59:443` | `bzib.nelreports.net` | `t13d1516h2_8daaf6152771_02713d6af862` | `t130200_1302_a56c5b993250` | 1 |
| `latrodectus.pcap` | `os_background` | `13.89.179.8:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `20.10.31.115:443` | `client.wns.windows.com` | `t12d180700_4b22cbed5bed_2dae41c691ec` | `t120200_c030_5333cdffa7d9` | 1 |
| `latrodectus.pcap` | `os_background` | `20.189.173.4:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `20.44.10.122:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `20.52.64.201:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `20.72.205.209:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 3 |
| `latrodectus.pcap` | `os_background` | `20.99.198.127:443` | `clients.config.office.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_845f7282a956` | 1 |
| `latrodectus.pcap` | `os_background` | `204.79.197.203:443` | `windows.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130200_1302_a56c5b993250` | 4 |
| `latrodectus.pcap` | `os_background` | `23.11.231.163:443` | `assets.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `latrodectus.pcap` | `os_background` | `23.221.22.46:443` | `th.bing.com` | `q13d0311h3_55b375c5d22e_5a1f323ef56d` | `—` | 1 |
| `latrodectus.pcap` | `os_background` | `23.221.24.71:443` | `www.bing.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `latrodectus.pcap` | `os_background` | `51.116.253.168:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `52.138.229.66:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `latrodectus.pcap` | `os_background` | `52.167.249.196:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 2 |
| `latrodectus.pcap` | `os_background` | `52.185.211.133:443` | `settings-win.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `lumma.pcap` | `malware` | `164.90.129.126:443` | `fixatmu.pics` | `t13d201200_2b729b4bf6f3_e24568c0d440` | `t130200_1302_a56c5b993250` | 6 |
| `lumma.pcap` | `malware` | `91.212.166.19:443` | `—` | `t13i140900_cbb2034c60b8_e7c285222651` | `t130200_1303_a56c5b993250` | 1 |
| `lumma.pcap` | `malware` | `91.84.106.132:22789` | `—` | `t13i140900_cbb2034c60b8_e7c285222651` | `t130200_1303_a56c5b993250` | 1 |
| `pikabot.pcap` | `malware` | `104.129.55.103:2224` | `—` | `t12i190700_d83cc789557e_7af1ed941c26` | `t120400_c030_12a20535f9be` | 29 |
| `pikabot.pcap` | `malware` | `158.220.80.157:9785` | `—` | `t12i190700_d83cc789557e_7af1ed941c26` | `t120400_c030_12a20535f9be` | 17 |
| `pikabot.pcap` | `malware` | `158.220.80.167:2967` | `—` | `t12i190700_d83cc789557e_7af1ed941c26` | `t120400_c030_12a20535f9be` | 29 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.138.254:443` | `spo-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.18.254:443` | `k-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.219.66:443` | `otelrules.azureedge.net` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120400_c030_7136cef64a82` | 5 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.246.254:443` | `t-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_46cf7c3c6b8f` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.246.57:443` | `fp-afd-nocache.azureedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_46cf7c3c6b8f` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.246.57:443` | `fp-afd.azureedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_46cf7c3c6b8f` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.253.254:443` | `t-ring-fallback.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.3.254:443` | `150d22b23feb0b1facbb199f44206987.nrb.footprintdns.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `rum14.perf.linkedin.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.107.42.254:443` | `l-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.69.116.104:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `13.91.231.123:443` | `checkappexec.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `131.253.33.254:443` | `a-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `150.171.22.254:443` | `ln-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `168.61.21.91:443` | `checkappexec.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `20.106.86.13:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.140.147.200:443` | `fp-afd.azurefd.us` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_a40378585332` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.189.173.18:443` | `mobile.events.data.microsoft.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `20.211.142.183:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.246.247.192:443` | `checkappexec.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.42.65.90:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.42.65.91:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `20.44.10.122:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.50.201.201:443` | `browser.pipe.aria.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 3 |
| `pikabot.pcap` | `malware_shared_stack` | `20.7.1.246:443` | `client.wns.windows.com` | `t12d210700_76e208dd3e22_2dae41c691ec` | `t120200_c030_5333cdffa7d9` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `20.7.1.246:443` | `client.wns.windows.com` | `t12d210700_76e208dd3e22_2dae41c691ec` | `—` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `20.99.185.48:443` | `fd.api.iris.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `204.79.197.222:443` | `fp.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 3 |
| `pikabot.pcap` | `malware_shared_stack` | `204.79.197.222:443` | `fp.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 4 |
| `pikabot.pcap` | `malware_shared_stack` | `204.79.197.254:443` | `a-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `207.246.123.214:443` | `gloverstech.com` | `t12d210700_76e208dd3e22_2dae41c691ec` | `t120400_c02c_eaf502adc2b6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `23.198.7.166:443` | `www.bing.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c02c_9bd66850b8f2` | 4 |
| `pikabot.pcap` | `malware_shared_stack` | `23.198.7.167:443` | `www.bing.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c02c_9bd66850b8f2` | 8 |
| `pikabot.pcap` | `malware_shared_stack` | `23.198.7.175:443` | `www.bing.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c02c_9bd66850b8f2` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `23.96.180.189:443` | `arc.msn.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `40.100.22.18:443` | `9f9ea7890a739e17ed71b7dc439cc8ac.nrb.footprintdns.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `40.126.28.21:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120400_c030_4e8089b08790` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `40.126.28.22:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120400_c030_4e8089b08790` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `40.126.29.13:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120400_c030_4e8089b08790` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `40.126.29.14:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `—` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `40.126.29.6:443` | `login.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120400_c030_4e8089b08790` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.108.8.254:443` | `wac-ring.msedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.109.13.124:443` | `officeclient.microsoft.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.109.8.88:443` | `mrodevicemgr.officeapps.live.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.113.194.132:443` | `ecs.office.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_044dc9b3196d` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.137.106.217:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 11 |
| `pikabot.pcap` | `malware_shared_stack` | `52.140.118.28:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.159.118.63:443` | `checkappexec.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.168.112.66:443` | `v10.events.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `52.168.117.169:443` | `browser.pipe.aria.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `52.191.219.104:443` | `settings-win.data.microsoft.com` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1204h2_c030_b252f78b95f6` | 2 |
| `pikabot.pcap` | `malware_shared_stack` | `72.21.81.200:443` | `fp-vp.azureedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_1cd53d319d8e` | 3 |
| `pikabot.pcap` | `malware_shared_stack` | `72.21.81.200:443` | `fp-vs.azureedge.net` | `t12d1909h2_d83cc789557e_7af1ed941c26` | `t1206h2_c030_1cd53d319d8e` | 1 |
| `pikabot.pcap` | `malware_shared_stack` | `72.25.64.8:443` | `gfe.nvidia.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120200_c028_344b4dce5a52` | 1 |
| `qakbot.pcap` | `malware` | `2.49.63.193:2222` | `—` | `t13i201000_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware` | `2.49.63.193:2222` | `—` | `t13i201100_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 4 |
| `qakbot.pcap` | `malware` | `81.224.201.143:2222` | `—` | `t13i201000_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware` | `81.224.201.143:2222` | `—` | `t13i201100_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 45 |
| `qakbot.pcap` | `malware_shared_stack` | `104.18.32.150:443` | `www.broadcom.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_6bbbaf601ed8` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `104.208.16.90:443` | `self.events.data.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.237.254:443` | `t-ring-fdv2.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c02f_a4615817fc8c` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.3.254:443` | `s-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `linkedin.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120200_c030_5333cdffa7d9` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `linkedin.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120400_c030_7136cef64a82` | 4 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `linkedin.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_7136cef64a82` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `www.linkedin.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120400_c030_7136cef64a82` | 6 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.42.14:443` | `www.linkedin.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_7136cef64a82` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.107.6.163:443` | `2070b6684b1aafe8a55bf1dd0bac1257.clo.footprintdns.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.69.239.72:443` | `self.events.data.microsoft.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c030_09f674154ab3` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `13.89.179.12:443` | `watson.events.data.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `142.250.114.106:443` | `www.google.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `142.250.114.106:443` | `www.google.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_6bbbaf601ed8` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `142.251.46.142:443` | `google.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `142.251.46.142:443` | `google.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_6bbbaf601ed8` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `147.154.26.35:443` | `oracle.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c02f_454a7dcb4449` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `152.199.24.163:443` | `static-ecst.licdn.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `152.216.11.110:443` | `irs.gov` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c02f_460f64128655` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `152.216.11.110:443` | `irs.gov` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120200_c02f_ec53b3cc8a64` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `172.64.155.106:443` | `www.broadcom.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_234ea6891581` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `172.64.155.106:443` | `www.broadcom.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_6bbbaf601ed8` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `184.28.38.170:443` | `www.oracle.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `184.28.38.170:443` | `www.oracle.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `184.30.116.4:443` | `www.cisco.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `20.241.21.87:443` | `checkappexec.microsoft.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120300_c030_09f674154ab3` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `20.81.111.85:443` | `microsoft.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1301_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `20.81.111.85:443` | `microsoft.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130200_1301_a56c5b993250` | 4 |
| `qakbot.pcap` | `malware_shared_stack` | `20.96.153.111:443` | `arc.msn.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `windows.msn.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `204.79.197.203:443` | `www.msn.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.194.166.29:443` | `www.irs.gov` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.194.166.29:443` | `www.irs.gov` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `23.214.32.215:443` | `www.cisco.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `23.214.60.113:443` | `www.xfinity.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.214.60.113:443` | `www.xfinity.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.221.22.213:443` | `assets.msn.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.59.109.220:443` | `www.cisco.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `23.59.109.220:443` | `www.cisco.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `40.126.28.18:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `40.126.29.7:443` | `login.microsoftonline.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `40.126.7.35:443` | `login.live.com` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t120400_c030_4e8089b08790` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `52.108.8.254:443` | `wac-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `52.109.52.148:443` | `officeclient.microsoft.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `52.123.128.254:443` | `dual-s-ring.msedge.net` | `t13d2012h2_2b729b4bf6f3_9e7b989ebec8` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `52.13.171.212:443` | `broadcom.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120400_c02f_d23d0754cf28` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `52.13.171.212:443` | `broadcom.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c02f_f4336c38a8ce` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `54.68.22.26:443` | `broadcom.com` | `t12d180800_4b22cbed5bed_7af1ed941c26` | `t120400_c02f_d23d0754cf28` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `69.58.187.40:443` | `www.verisign.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c030_454a7dcb4449` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `72.13.63.40:443` | `verisign.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c030_454a7dcb4449` | 5 |
| `qakbot.pcap` | `malware_shared_stack` | `72.13.63.40:443` | `www.verisign.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120300_c030_454a7dcb4449` | 3 |
| `qakbot.pcap` | `malware_shared_stack` | `72.163.4.185:443` | `cisco.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120100_c02f_bcb145a8c2a7` | 5 |
| `qakbot.pcap` | `malware_shared_stack` | `74.6.143.25:443` | `www.yahoo.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1301_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `74.6.143.25:443` | `www.yahoo.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1301_0ee26285a86f` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `74.6.231.21:443` | `yahoo.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1301_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `77.105.141.154:443` | `floatfil.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `77.105.141.154:443` | `floatfil.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 27 |
| `qakbot.pcap` | `malware_shared_stack` | `96.114.21.40:443` | `xfinity.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t120200_c030_696072bc484d` | 2 |
| `qakbot.pcap` | `malware_shared_stack` | `96.7.169.183:443` | `www.microsoft.com` | `t13d201100_2b729b4bf6f3_9e7b989ebec8` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `malware_shared_stack` | `96.7.169.183:443` | `www.microsoft.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 4 |
| `qakbot.pcap` | `malware_shared_stack` | `98.137.11.163:443` | `yahoo.com` | `t13d201200_2b729b4bf6f3_2e4f304f1f45` | `t130300_1301_0ee26285a86f` | 2 |
| `qakbot.pcap` | `os_background` | `13.107.21.200:443` | `th.bing.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `13.107.237.57:443` | `edgeassetservice.azureedge.net` | `t13d1615h2_e72c3b3287f1_f37e75b10bcc` | `t1206h2_c02f_46cf7c3c6b8f` | 1 |
| `qakbot.pcap` | `os_background` | `13.107.237.57:443` | `edgeassetservice.azureedge.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 2 |
| `qakbot.pcap` | `os_background` | `13.107.237.57:443` | `edgeassetservice.azureedge.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h2_c02f_46cf7c3c6b8f` | 2 |
| `qakbot.pcap` | `os_background` | `13.107.5.88:443` | `evoke-windowsservices-tas.msedge.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `qakbot.pcap` | `os_background` | `13.107.6.158:443` | `business.bing.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h2_c030_044dc9b3196d` | 2 |
| `qakbot.pcap` | `os_background` | `20.189.173.11:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `os_background` | `20.189.173.15:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `os_background` | `20.189.173.4:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `os_background` | `20.191.46.109:443` | `array601.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 1 |
| `qakbot.pcap` | `os_background` | `20.228.85.55:443` | `checkappexec.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_09f674154ab3` | 1 |
| `qakbot.pcap` | `os_background` | `20.42.65.90:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 2 |
| `qakbot.pcap` | `os_background` | `20.42.65.90:443` | `v20.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `os_background` | `20.42.73.24:443` | `v10.events.data.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t120300_c030_7b8393cc4720` | 1 |
| `qakbot.pcap` | `os_background` | `20.54.24.231:443` | `array614.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 6 |
| `qakbot.pcap` | `os_background` | `20.54.25.4:443` | `array616.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `edgeservices.bing.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `th.bing.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 2 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `th.bing.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 4 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `th.bing.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 2 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `www.bing.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `www.bing.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.200:443` | `www.bing.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.203:443` | `api.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.203:443` | `windows.msn.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c030_340ed812b110` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.203:443` | `windows.msn.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.203:443` | `windows.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.203:443` | `www.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1205h2_c030_015e35fdd027` | 4 |
| `qakbot.pcap` | `os_background` | `204.79.197.222:443` | `fp.msedge.net` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1205h2_c030_015e35fdd027` | 1 |
| `qakbot.pcap` | `os_background` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1615h2_e72c3b3287f1_f37e75b10bcc` | `t1206h2_c030_044dc9b3196d` | 3 |
| `qakbot.pcap` | `os_background` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h2_c030_044dc9b3196d` | 5 |
| `qakbot.pcap` | `os_background` | `204.79.197.239:443` | `edge.microsoft.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `—` | 1 |
| `qakbot.pcap` | `os_background` | `23.201.67.156:443` | `disc601.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1206h1_c030_9bd66850b8f2` | 1 |
| `qakbot.pcap` | `os_background` | `23.202.51.155:443` | `assets.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `qakbot.pcap` | `os_background` | `23.202.51.185:443` | `assets.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `os_background` | `23.221.22.215:443` | `assets.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `os_background` | `23.221.220.149:443` | `assets.msn.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `os_background` | `23.221.220.154:443` | `assets.msn.com` | `t13d2013h2_2b729b4bf6f3_2e4f304f1f45` | `t130300_1302_0ee26285a86f` | 1 |
| `qakbot.pcap` | `os_background` | `23.47.50.140:443` | `prod-streaming-video-msn-com.akamaized.net` | `t13d1615h2_e72c3b3287f1_f37e75b10bcc` | `t1202h1_c02b_87b1562aab70` | 2 |
| `qakbot.pcap` | `os_background` | `23.47.50.140:443` | `prod-streaming-video-msn-com.akamaized.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h1_c02b_9bd66850b8f2` | 2 |
| `qakbot.pcap` | `os_background` | `23.47.50.167:443` | `img-s-msn-com.akamaized.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h2_c02b_9bd66850b8f2` | 1 |
| `qakbot.pcap` | `os_background` | `23.47.50.175:443` | `img-s-msn-com.akamaized.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h2_c02b_9bd66850b8f2` | 1 |
| `qakbot.pcap` | `os_background` | `23.47.50.180:443` | `prod-streaming-video-msn-com.akamaized.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t1206h1_c02b_9bd66850b8f2` | 1 |
| `qakbot.pcap` | `os_background` | `23.47.50.184:443` | `aefd.nelreports.net` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `os_background` | `40.126.7.35:443` | `login.live.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t120400_c030_4e8089b08790` | 1 |
| `qakbot.pcap` | `os_background` | `51.104.164.114:443` | `array605.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 3 |
| `qakbot.pcap` | `os_background` | `51.104.167.245:443` | `array608.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 3 |
| `qakbot.pcap` | `os_background` | `51.104.167.255:443` | `array609.prod.do.dsp.mp.microsoft.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1203h2_c02c_340ed812b110` | 9 |
| `qakbot.pcap` | `os_background` | `52.109.8.44:443` | `nexusrules.officeapps.live.com` | `t12d1809h2_4b22cbed5bed_7af1ed941c26` | `t1204h2_c030_47a7b74a77ff` | 1 |
| `qakbot.pcap` | `os_background` | `52.123.246.42:443` | `config.edge.skype.com` | `t13d1615h2_e72c3b3287f1_f37e75b10bcc` | `t130200_1302_a56c5b993250` | 1 |
| `qakbot.pcap` | `os_background` | `52.123.246.42:443` | `config.edge.skype.com` | `t13d1616h2_e72c3b3287f1_e5627efa2ab1` | `t130200_1302_a56c5b993250` | 1 |
| `sectoprat.pcap` | `malware` | `104.21.24.30:443` | `desk-app-now.com` | `t13d201200_2b729b4bf6f3_e24568c0d440` | `t130200_1302_234ea6891581` | 1 |
| `sectoprat.pcap` | `malware` | `185.95.159.55:443` | `vishneviyjazz.ru` | `t13d201200_2b729b4bf6f3_e24568c0d440` | `t130200_1302_a56c5b993250` | 9 |
| `socgholish.pcap` | `malware` | `5.161.113.150:25658` | `—` | `t10i070500_c50f5591e341_950472255fe9` | `t100200_c014_5333cdffa7d9` | 6 |
| `socgholish.pcap` | `malware_shared_stack` | `172.67.74.152:443` | `api.ipify.org` | `t12d210700_76e208dd3e22_2dae41c691ec` | `t120500_c02f_b508675693ed` | 1 |
| `socgholish.pcap` | `malware_shared_stack` | `45.59.170.106:443` | `aphqj.members.openarmscv.com` | `t12d190800_d83cc789557e_7af1ed941c26` | `t120500_c02c_45145cc9ca06` | 1 |
| `socgholish.pcap` | `malware_shared_stack` | `66.135.17.87:443` | `retraining.allstardriving.org` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1206h2_c02c_17136cd5846b` | 2 |
| `socgholish.pcap` | `malware_shared_stack` | `72.52.136.210:443` | `psiewdr.org` | `t13d1516h2_8daaf6152771_02713d6af862` | `t1207h2_c02f_cf25e267ce22` | 1 |
