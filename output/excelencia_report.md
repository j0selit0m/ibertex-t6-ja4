# Informe de Excelencia · Análisis de capturas con LLM + MCP `tshark` (Ibertex T6)

- **Fecha de ejecución:** 2026-12-15 22:10 UTC
- **Arquitectura:** Servidor MCP JSON-RPC 2.0 (`mcp_tshark/server.py`) conectado a `tshark` 4.x + `fingerprints/ja4db.csv` + logs Zeek/Suricata.
- **Casos evaluados:** 8 PCAPs reales del laboratorio (tráfico legítimo incluyendo colisión Go y Chromium, malware real con ruido Windows `os_background`, QUIC/HTTP3, ECH real y evasión de cifrados).

## 1. Resumen comparativo (tasa de acierto, error, alucinaciones y coste)

| Proveedor / Modelo | Modo | Casos OK | Acierto (%) | Error (%) | Citas totales | Alucinaciones verificadas | Tasa alucinación | Llamadas MCP | Tokens (in + out) | Tiempo total |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ollama:qwen2.5:3b` | `baseline` | 5/8 | 62.5% | 37.5% | 39 | 39 | 100.0% | 0 | 1548 + 1721 | 38.2 s |
| `ollama:qwen2.5:3b` | `mcp_tshark` | 7/8 | 87.5% | 12.5% | 63 | 7 | 11.1% | 31 | 59799 + 6599 | 278.7 s |
| `gemini:gemini-3.5-flash-lite` | `baseline` | 6/8 | 75.0% | 25.0% | 27 | 27 | 100.0% | 0 | 1388 + 1493 | 19.1 s |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | 8/8 | 100.0% | 0.0% | 64 | 0 | 0.0% | 35 | 134243 + 4498 | 156.6 s |

## 2. Desglose por caso de prueba y alucinaciones detectadas

| Modelo | Modo | Caso | PCAP | Clasificación | Veredicto | Citas / Alucinaciones | Detalle de alucinaciones (si hubo) | Herramientas MCP usadas |
|---|---|---|---|---|---|---:|---|---|
| `ollama:qwen2.5:3b` | `baseline` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Error | `mixed_malware_and_os_noise` | 5 / 5 | JA4:404040404040; IP:192.168.1.10; IP:10.0.0.1; SNI:mail.example.com; SNI:api.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Error | `mixed_malware_and_os_noise` | 6 / 6 | JA4:4:00:00:00:00:00:00:00; JA4:4:00:00:00:00:00:00:01; IP:192.168.1.1; IP:10.0.0.1; SNI:example.com; SNI:malicious-site.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4#000000; JA4:JA4#000001; IP:192.168.1.1; IP:10.0.0.1; SNI:malware.example.com; SNI:malware2.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; IP:10.0.0.5; SNI:malware.example.com; SNI:malware-logs.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; IP:10.0.0.1; SNI:malware.example.com; SNI:192.168.1.100:443 | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Error | `parse_error` | 0 / 0 | — | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 6 / 6 | JA4:JA4#0000000000000000000000000000000000000000000000000000000000000000; JA4:JA4#0000000000000000000000000000000000000000000000000000000000000000; IP:192.0.2.1; IP:198.51.100.1; SNI:example.com; SNI:www.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 4 / 4 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; SNI:autofirmado.example.com | `—` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Acierto | `legit` | 3 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 21 / 1 | JA4:t13d1517h2_8daaf6152771_a323h2_8daaf6152771_f10ceb9fcfd7 | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `malware` | 2 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,query_sensor_alerts,query_sensor_alerts,query_sensor_alerts,query_sensor_alerts,query_sensor_alerts,query_sensor_alerts,pcap_overview,extract_tls_quic_flows,inspect_stream_handshake,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `malware` | 23 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Error | `legit` | 3 / 3 | JA4:...; IP:...; SNI:... | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 0 | — | `pcap_overview,extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 4 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 3 / 3 | JA4:JA4#0123456789; IP:192.0.2.1; SNI:autofirmado.example.com | `extract_tls_quic_flows` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Acierto | `legit` | 4 / 4 | JA4:t13d1516h2_8daaf6152771_e827027d7f7c; IP:192.168.1.50; IP:93.184.216.34; SNI:example.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 3 / 3 | JA4:t13d1516h2_8daaf6152771_3d98d28f08f8; IP:142.250.185.195; SNI:sede.administracion.gob.es | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C3_malware_lumma` | `malware/lumma.pcap` | Error | `parse_error` | 0 / 0 | — | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 5 / 5 | JA4:t13d1516h2_3d6a545465a3_99484b8d7c2a; IP:185.220.101.5; IP:20.99.132.105; SNI:asyncrat-c2.example.com; SNI:fe3.delivery.mp.microsoft.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `malware` | 6 / 6 | JA4:t13d1516h2_8daaf6152771_c5861448b11a; JA4:t13d1516h2_3b013b5e4063_26e84d41e6a9; IP:192.168.1.100; IP:185.220.101.5; SNI:updates.microsoft.com; SNI:nocert.api.c2-callback.local | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 4 | JA4:t13d150400; IP:192.168.1.100; IP:203.0.113.50; SNI:dmz.example.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Error | `parse_error` | 0 / 0 | — | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 5 / 5 | JA4:t13d150800; JA4:t13d000000; IP:192.168.1.100; IP:10.0.0.5; SNI:evasion-test.local | `—` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Acierto | `legit` | 4 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 11 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `malware` | 6 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 9 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 19 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 6 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,inspect_stream_handshake,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 5 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,inspect_stream_handshake,inspect_stream_handshake` |

## 3. Trazabilidad obligatoria (Norma 3.1: Prompts, Modelos y Coste)

### Prompt de sistema (`mcp_tshark`)
```text
Eres un analista SOC experto en tráfico cifrado TLS/QUIC y huellas JA4+ para Ibertex Logística. Tienes acceso a herramientas MCP reales de tshark y a la base curada ja4db.csv. REGLA ESTRICTA: No inventes ninguna IP, SNI, puerto, protocolo ni huella JA4. Usa SIEMPRE las herramientas MCP primero para inspeccionar el PCAP y consultar ja4db.csv. Distingue entre tráfico legítimo (`legit`), ruido de fondo de Windows (`os_background`, p.ej. Microsoft/Bing/MSN), anomalías simuladas (`anomalous_sim`) y malware real (`malware`). Al terminar, devuelve ÚNICAMENTE un JSON válido con esta estructura exacta:
{"verdict": "legit|malware|anomalous|mixed_malware_and_os_noise", "malicious_detected": true|false, "cited_ja4": ["..."], "cited_ips": ["..."], "cited_snis": ["..."], "summary": "explicación breve basada solo en los datos observados"}
```

### Prompt de sistema (`baseline` sin herramientas)
```text
Eres un analista SOC experto en tráfico cifrado TLS/QUIC y huellas JA4+. Responde sin acceso a herramientas externas ni al contenido del PCAP. Devuelve ÚNICAMENTE un JSON válido con esta estructura exacta:
{"verdict": "legit|malware|anomalous|mixed_malware_and_os_noise", "malicious_detected": true|false, "cited_ja4": ["..."], "cited_ips": ["..."], "cited_snis": ["..."], "summary": "explicación breve"}
```

### Notas de coste y verificación
- Los modelos locales (`ollama`) no tienen coste económico en API; su coste se mide en **tokens procesados, tiempo de inferencia y uso de GPU/VRAM local**.
- Cualquier huella `JA4`, `IP` o `SNI` citada por el modelo que no aparezca literalmente en el resultado de `tshark -r <pcap>` se contabiliza automáticamente como **alucinación verificada**.
