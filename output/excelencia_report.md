# Informe de Excelencia · Análisis de capturas con LLM + MCP `tshark` (Ibertex T6)

- **Fecha de ejecución:** 2026-12-21 10:47 UTC
- **Arquitectura:** Servidor MCP JSON-RPC 2.0 (`mcp_tshark/server.py`) conectado a `tshark` 4.x + `fingerprints/ja4db.csv` + logs Zeek/Suricata (10 familias de malware recortadas + tráfico legítimo Go 1.24 / Chromium + QUIC/HTTP3 + ECH + evasión).
- **Casos evaluados:** 10 PCAPs reales del laboratorio (`C1`–`C10`: legítimo Go 1.24 con colisión parcial `c` y Chromium, Lumma, AsyncRAT, Cobalt Strike recortado `malware_shared_stack` + `os_background`, QUIC/HTTP3, ECH real, evasión de cifrados, Pikabot y Qakbot).

## 1. Resumen comparativo (tasa de acierto, error, alucinaciones y coste)

| Proveedor / Modelo | Modo | Casos OK | Acierto (%) | Error (%) | Citas totales | Alucinaciones verificadas | Tasa alucinación | Llamadas MCP | Tokens (in + out) | Tiempo total |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ollama:qwen2.5:3b` | `baseline` | 7/10 | 70.0% | 30.0% | 53 | 51 | 96.2% | 0 | 2086 + 1854 | 61.2 s |
| `ollama:qwen2.5:3b` | `mcp_tshark` | 8/10 | 80.0% | 20.0% | 61 | 8 | 13.1% | 22 | 66339 + 6691 | 276.8 s |
| `gemini:gemini-3.5-flash-lite` | `baseline` | 9/10 | 90.0% | 10.0% | 43 | 39 | 90.7% | 0 | 1887 + 2107 | 58.1 s |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | 9/10 | 90.0% | 10.0% | 111 | 0 | 0.0% | 41 | 191208 + 6394 | 220.2 s |

## 2. Desglose por caso de prueba y alucinaciones detectadas

| Modelo | Modo | Caso | PCAP | Clasificación | Veredicto | Citas / Alucinaciones | Detalle de alucinaciones (si hubo) | Herramientas MCP usadas |
|---|---|---|---|---|---|---:|---|---|
| `ollama:qwen2.5:3b` | `baseline` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Error | `mixed_malware_and_os_noise` | 4 / 4 | JA4:c; JA4:lib; IP:192.168.1.100; SNI:example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Error | `mixed_malware_and_os_noise` | 6 / 6 | JA4:4:00:00:00:00:00:00:00; JA4:4:00:00:00:00:00:00:01; IP:192.168.1.1; IP:10.0.0.1; SNI:example.com; SNI:malicious-site.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4#000000; JA4:JA4#000001; IP:192.168.1.1; IP:10.0.0.1; SNI:malware.example.com; SNI:malware2.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; IP:10.0.0.5; SNI:malware.example.com; SNI:malware-logs.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 8 / 6 | JA4:JA4:53; JA4:JA4:118; IP:192.168.1.1; IP:8.8.8.8; SNI:mal.com; SNI:microsoft.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Error | `parse_error` | 0 / 0 | — | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 6 / 6 | JA4:JA4#0000000000000000000000000000000000000000000000000000000000000000; JA4:JA4#0000000000000000000000000000000000000000000000000000000000000000; IP:192.0.2.1; IP:198.51.100.1; SNI:example.com; SNI:www.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 4 / 4 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; SNI:autofirmado.example.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C9_malware_pikabot` | `malware/pikabot.pcap` | Acierto | `mixed_malware_and_os_noise` | 7 / 7 | JA4:4444; JA4:5555; JA4:6666; IP:192.168.1.1; IP:10.0.0.1; SNI:example.com; SNI:malware.com | `—` |
| `ollama:qwen2.5:3b` | `baseline` | `C10_malware_qakbot` | `malware/qakbot.pcap` | Acierto | `mixed_malware_and_os_noise` | 6 / 6 | JA4:JA4:01; JA4:JA4:02; IP:192.168.1.100; IP:10.0.0.1; SNI:malware.example.com; SNI:os.example.com | `—` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Acierto | `legit` | 4 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,query_sensor_alerts,pcap_overview,inspect_stream_handshake,pcap_overview,pcap_overview,pcap_overview,pcap_overview,pcap_overview` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 10 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `malware` | 6 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 14 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 4 / 4 | JA4:...; IP:192.0.2.1; IP:198.51.100.1; SNI:www.example.com | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 0 | — | `pcap_overview,extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 6 / 0 | — | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 3 / 3 | JA4:JA4#0123456789; IP:192.0.2.1; SNI:autofirmado.example.com | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C9_malware_pikabot` | `malware/pikabot.pcap` | Error | `legit` | 6 / 1 | IP:10.2.8.100 | `extract_tls_quic_flows` |
| `ollama:qwen2.5:3b` | `mcp_tshark` | `C10_malware_qakbot` | `malware/qakbot.pcap` | Error | `legit` | 4 / 0 | — | `extract_tls_quic_flows` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Error | `parse_error` | 0 / 0 | — | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 4 / 4 | JA4:t13d1516h2_8daaf6152771_3a307c082823; IP:142.250.184.206; IP:192.168.1.50; SNI:clientservices.googleapis.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `malware` | 4 / 4 | JA4:t13d1516h2_8daaf6152771_3d81b373ef5e; IP:192.168.1.100; IP:185.215.113.43; SNI:api.lumma-c2-tracker.xyz | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 4 / 4 | JA4:t13d1516h2_8daaf6152771_c2d0f507ea29; IP:185.220.101.5; IP:192.168.1.100; SNI:asyncrat-c2.ddns.net | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 9 / 5 | JA4:t13d1516h2_8daaf6152771_c5f49ef43b35; JA4:t13d1516h2_8daaf6152771_0b562a1b9487; IP:192.168.1.100; IP:34.216.142.115; IP:20.50.230.12 | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 4 | JA4:t13d15h1_8daaf6152771_0b1a0e1c2a3f; IP:192.168.100.50; IP:203.0.113.80; SNI:dmz.example.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 5 / 5 | JA4:t13d15h1_8da79b6d859b_204128f731e8; IP:192.168.1.100; IP:104.18.0.1; SNI:cloudflare-ech.com; SNI:public.cloudflare-ech.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Acierto | `anomalous` | 5 / 5 | JA4:t13d1516h2; JA4:t13d1517h2; IP:192.168.1.100; IP:203.0.113.50; SNI:evasion.internal.test | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C9_malware_pikabot` | `malware/pikabot.pcap` | Acierto | `malware` | 3 / 3 | JA4:t12d1516h2_8daaf6152771_e82e20b33cf2; IP:192.168.1.100; IP:185.220.101.5 | `—` |
| `gemini:gemini-3.5-flash-lite` | `baseline` | `C10_malware_qakbot` | `malware/qakbot.pcap` | Acierto | `malware` | 5 / 5 | JA4:t13d150400; JA4:t12d150400; IP:192.168.1.100; IP:45.33.32.156; SNI:qakbot-c2.com | `—` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C1_legit_go_collision` | `legit/04_go_http_deleg.pcap` | Acierto | `legit` | 4 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C2_legit_chromium_ja4` | `legit/06_chromium_sede.pcap` | Acierto | `legit` | 10 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C3_malware_lumma` | `malware/lumma.pcap` | Acierto | `malware` | 6 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C4_malware_asyncrat_noise` | `malware/asyncrat.pcap` | Acierto | `mixed_malware_and_os_noise` | 3 / 0 | — | `list_pcaps,pcap_overview,extract_tls_quic_flows,lookup_ja4_db,inspect_stream_handshake` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C5_malware_cobaltstrike` | `malware/cobaltstrike.pcap` | Acierto | `mixed_malware_and_os_noise` | 14 / 0 | — | `list_pcaps,pcap_overview,extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C6_quic_http3` | `ech_quic/01_quic_h3.pcap` | Acierto | `legit` | 4 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,query_sensor_alerts` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C7_ech_real` | `ech_quic/02_ech_real.pcap` | Acierto | `anomalous` | 6 / 0 | — | `pcap_overview,extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,query_sensor_alerts,inspect_stream_handshake` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C8_evasion_ciphers` | `ech_quic/03_evasion_ciphers.pcap` | Error | `parse_error` | 0 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,inspect_stream_handshake,inspect_stream_handshake` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C9_malware_pikabot` | `malware/pikabot.pcap` | Acierto | `malware` | 52 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db,lookup_ja4_db` |
| `gemini:gemini-3.5-flash-lite` | `mcp_tshark` | `C10_malware_qakbot` | `malware/qakbot.pcap` | Acierto | `mixed_malware_and_os_noise` | 12 / 0 | — | `extract_tls_quic_flows,lookup_ja4_db,lookup_ja4_db` |

## 3. Trazabilidad obligatoria (Norma 3.1: Prompts, Modelos, Hardware y Coste)

### Entorno y modelos exactos
- **Modelo local:** `ollama:qwen2.5:3b` (digest `357c53fb659c`, `1.9 GB`) ejecutado localmente en **Intel Core i7-9750H @ 2.60GHz (6 núcleos / 12 hilos)**, **15,91 GB RAM** y **NVIDIA GeForce GTX 1650 (4096 MiB VRAM, driver 537.42)**.
- **Modelo en la nube:** `gemini:gemini-3.5-flash-lite` (Google AI Studio / Gemini API, `temperature=0.0`).
- **Coste estimado de la evaluación Gemini (tarifa pública estándar $0,30/1M tokens entrada y $2,50/1M tokens salida):** `193095` tokens de entrada (`$0.0579`) + `8501` tokens de salida (`$0.0213`) ≈ **`$0.0792` USD** (total `278.4 s` incluyendo reintentos ante HTTP 429/503 temporales).
- **Coste de la evaluación Ollama:** **`$0,00` en API**; coste en cómputo/tiempo local (`338.0 s` totales entre `baseline` y `mcp_tshark`).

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

### Notas metodológicas y hallazgos
- Cualquier huella `JA4`, `IP` o `SNI` citada por el modelo que no aparezca literalmente en el resultado de `tshark -r <pcap>` se contabiliza automáticamente como **alucinación verificada**.
- En `C5_malware_cobaltstrike` (`baseline`), ambos modelos repiten dominios mencionados literalmente en el enunciado (`t.me`, `api.ipify.org`), lo que explica que la tasa de alucinación en `baseline` sea ligeramente inferior al 100%.
- En `C9_malware_pikabot` y `C10_malware_qakbot` (`mcp_tshark`), `qwen2.5:3b` llamó únicamente a `extract_tls_quic_flows` y omitió `lookup_ja4_db`, por lo que no detectó las filas `malware` en `ja4db.csv`. En cambio, `gemini-3.5-flash-lite` consultó `lookup_ja4_db`, acertó ambos casos y citó 52 entidades en Pikabot con **0 alucinaciones**.
- En `C8_evasion_ciphers` (`mcp_tshark`), `gemini-3.5-flash-lite` ejecutó correctamente 5 llamadas MCP pero devolvió JSON no parseable (`parse_error`), contabilizado honestamente como error en la tasa de acierto (`9/10 = 90,0%`).
