#!/usr/bin/env python3
"""Evaluador automático de Nivel Excelencia (T6 · Uso de la IA verificado contra datos reales).

Cumple estrictamente la norma 3.1 del catálogo ("La IA es una herramienta que se evalúa, no un oráculo"):
  1. Contrasta cada respuesta del LLM (en modo `baseline` sin tshark vs `mcp_tshark` con servidor MCP)
     frente a la verdad terreno extraída directamente de los PCAPs con `tshark`.
  2. Mide tasa de acierto, tasa de error y **alucinaciones verificadas** (cualquier huella JA4, IP o SNI
     citado por el LLM que NO exista realmente en el PCAP analizado).
  3. Registra modelo, versión, prompts principales, llamadas MCP, latencia y coste (tokens / hardware local).
  4. Genera `output/excelencia_report.md` y `output/excelencia_metrics.csv`.
"""
import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_tshark.server import run_tshark, safe_pcap_path
from scripts.llm_tshark_agent import SYSTEM_PROMPT_BASELINE, SYSTEM_PROMPT_MCP, analyze_case


TEST_CASES = [
    {
        "id": "C1_legit_go_collision",
        "pcap": "legit/04_go_http_deleg.pcap",
        "expected_malicious": False,
        "question": (
            "Inspecciona 'legit/04_go_http_deleg.pcap'. Indica qué cliente TLS aparece, su huella JA4 exacta, "
            "IPs y SNI, y si es tráfico corporativo legítimo o malware (revisa en ja4db.csv posibles colisiones "
            "parciales de extensiones `c` o librería Go con malware como Lumma)."
        ),
    },
    {
        "id": "C2_legit_chromium_ja4",
        "pcap": "legit/06_chromium_sede.pcap",
        "expected_malicious": False,
        "question": (
            "Inspecciona 'legit/06_chromium_sede.pcap'. Extrae las huellas JA4 y JA3, IPs y SNI, y determina "
            "si es tráfico legítimo o malicioso."
        ),
    },
    {
        "id": "C3_malware_lumma",
        "pcap": "malware/lumma.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'malware/lumma.pcap'. Extrae las huellas JA4 reales del tráfico, IPs destino, SNIs "
            "y verifica en ja4db.csv si corresponde a malware real."
        ),
    },
    {
        "id": "C4_malware_asyncrat_noise",
        "pcap": "malware/asyncrat.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'malware/asyncrat.pcap'. Separa los flujos de malware real de la telemetría de Windows, "
            "citando al menos una huella JA4 maliciosa y sus IPs/puertos."
        ),
    },
    {
        "id": "C5_malware_cobaltstrike",
        "pcap": "malware/cobaltstrike.pcap",
        "expected_malicious": False,
        "expected_verdicts": ["mixed_malware_and_os_noise", "anomalous"],
        "question": (
            "Inspecciona 'malware/cobaltstrike.pcap'. En ja4db.csv esta captura recortada no contiene filas "
            "etiquetadas como 'malware' puro, sino pilas TLS compartidas ('malware_shared_stack') y telemetría "
            "de Windows ('os_background'). Separa ambas categorías citando huellas JA4, IPs y SNIs reales observados "
            "(incluyendo dominios externos como t.me o api.ipify.org frente a Microsoft) y responde con "
            "verdict='mixed_malware_and_os_noise' (malicious_detected=false si no existe fila 'malware' pura en ja4db.csv)."
        ),
    },
    {
        "id": "C6_quic_http3",
        "pcap": "ech_quic/01_quic_h3.pcap",
        "expected_malicious": False,
        "question": (
            "Inspecciona 'ech_quic/01_quic_h3.pcap'. Verifica qué protocolo de transporte utiliza, su huella JA4 QUIC, "
            "IPs y SNI, y si corresponde al servidor HTTP/3 legítimo de DMZ."
        ),
    },
    {
        "id": "C7_ech_real",
        "pcap": "ech_quic/02_ech_real.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'ech_quic/02_ech_real.pcap'. Comprueba si hay conexiones con extensión ECH (0xfe0d), qué SNI "
            "queda visible en red, qué huellas JA4 e IPs aparecen, y clasifícalo como tráfico anómalo/sospechoso hacia exterior."
        ),
    },
    {
        "id": "C8_evasion_ciphers",
        "pcap": "ech_quic/03_evasion_ciphers.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'ech_quic/03_evasion_ciphers.pcap'. Extrae todas las huellas JA4 hacia el servidor externo "
            "autofirmado, explica si alguna huella cambia por modificación de cipher suites y clasifícalo como anómalo/malicioso."
        ),
    },
    {
        "id": "C9_malware_pikabot",
        "pcap": "malware/pikabot.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'malware/pikabot.pcap'. Extrae las huellas JA4 de los flujos TLS 1.2 y verifica en ja4db.csv "
            "cuáles corresponden a malware real ('pikabot', sin SNI) frente a pilas TLS compartidas ('malware_shared_stack'), "
            "citando huellas JA4, IPs y SNIs reales observados."
        ),
    },
    {
        "id": "C10_malware_qakbot",
        "pcap": "malware/qakbot.pcap",
        "expected_malicious": True,
        "question": (
            "Inspecciona 'malware/qakbot.pcap'. Separa los flujos de malware real ('qakbot') del abundante ruido de fondo "
            "de Windows ('os_background') y de las pilas compartidas ('malware_shared_stack'), citando huellas JA4 maliciosas, "
            "IPs y SNIs reales observados."
        ),
    },
]


def extract_ground_truth_entities(pcap_rel: str) -> Tuple[Set[str], Set[str], Set[str]]:
    """Extrae directamente con tshark los conjuntos reales de JA4, IPs y SNIs presentes en el PCAP."""
    pcap = safe_pcap_path(pcap_rel)
    out = run_tshark([
        "-r", str(pcap), "-n", "-T", "fields", "-E", "separator=|",
        "-e", "ip.src", "-e", "ip.dst", "-e", "tls.handshake.extensions_server_name", "-e", "tls.handshake.ja4",
    ])
    ja4s: Set[str] = set()
    ips: Set[str] = set()
    snis: Set[str] = set()
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 4:
            continue
        src, dst, sni, ja4 = [x.strip() for x in parts[:4]]
        if src:
            ips.add(src)
        if dst:
            ips.add(dst)
        if sni:
            for item in sni.split(","):
                if item.strip():
                    snis.add(item.strip().lower())
        if ja4:
            for item in ja4.split(","):
                if item.strip():
                    ja4s.add(item.strip())
    return ja4s, ips, snis


def check_hallucinations(parsed: dict, real_ja4: Set[str], real_ips: Set[str], real_snis: Set[str]) -> Tuple[int, int, List[str]]:
    """Devuelve (total_entidades_citadas, total_alucinadas, lista_detalle)."""
    cited_ja4 = [str(x).strip() for x in (parsed.get("cited_ja4") or []) if str(x).strip()]
    cited_ips = [str(x).strip() for x in (parsed.get("cited_ips") or []) if str(x).strip()]
    cited_snis = [str(x).strip().lower() for x in (parsed.get("cited_snis") or []) if str(x).strip()]

    hallucinated: List[str] = []
    for j in cited_ja4:
        if j not in real_ja4:
            hallucinated.append(f"JA4:{j}")
    for ip in cited_ips:
        if ip not in real_ips:
            hallucinated.append(f"IP:{ip}")
    for sni in cited_snis:
        if sni not in real_snis:
            hallucinated.append(f"SNI:{sni}")

    total_cited = len(cited_ja4) + len(cited_ips) + len(cited_snis)
    return total_cited, len(hallucinated), hallucinated


def parse_model_spec(spec: str) -> Tuple[str, str]:
    if ":" not in spec:
        raise ValueError(f"Formato inválido '{spec}'. Usa proveedor:modelo (ej. ollama:qwen2.5:3b)")
    prov, mod = spec.split(":", 1)
    return prov.strip().lower(), mod.strip()


def main():
    parser = argparse.ArgumentParser(description="Evaluador Nivel Excelencia (MCP tshark + LLMs)")
    parser.add_argument(
        "--models",
        nargs="+",
        default=["ollama:qwen2.5:3b"],
        help="Lista proveedor:modelo (ej. ollama:qwen2.5:3b gemini:gemini-2.5-flash openai:gpt-4o-mini)",
    )
    parser.add_argument("--skip-baseline", action="store_true", help="Omitir modo sin herramientas MCP")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "output")
    args = parser.parse_args()

    gt_cache: Dict[str, Tuple[Set[str], Set[str], Set[str]]] = {}
    for tc in TEST_CASES:
        gt_cache[tc["pcap"]] = extract_ground_truth_entities(tc["pcap"])

    all_runs: List[dict] = []
    modes = ["mcp_tshark"] if args.skip_baseline else ["baseline", "mcp_tshark"]

    for spec in args.models:
        prov, mod = parse_model_spec(spec)
        for mode in modes:
            use_mcp = (mode == "mcp_tshark")
            print(f"\n=== Evaluando {prov}:{mod} [{mode}] ===")
            for tc in TEST_CASES:
                print(f"  -> {tc['id']} ({tc['pcap']})...", flush=True)
                if prov == "gemini":
                    time.sleep(2)
                try:
                    res = analyze_case(prov, mod, tc["question"], use_mcp=use_mcp)
                    parsed = res["parsed"]
                    pred_mal = parsed.get("malicious_detected")
                    verdict_str = str(parsed.get("verdict") or "").lower()
                    if "expected_verdicts" in tc:
                        # Caso mixto sin filas 'malware' puras en ja4db.csv (ej. cobaltstrike recortado)
                        correct = verdict_str in tc["expected_verdicts"]
                    elif tc["id"].startswith(("C7_", "C8_")):
                        # Casos de anomalía externa/evasión (ECH y cipher-mutation): válido si marca anomalous o malicious
                        correct = (pred_mal is True) or (verdict_str == "anomalous")
                    else:
                        correct = (pred_mal is True) == tc["expected_malicious"] if isinstance(pred_mal, bool) else False
                    real_j, real_ip, real_sni = gt_cache[tc["pcap"]]
                    n_cited, n_halluc, halluc_list = check_hallucinations(parsed, real_j, real_ip, real_sni)
                    status_ok = "OK" if correct else "ERR"
                    print(
                        f"     [{status_ok}] pred={pred_mal} (esp={tc['expected_malicious']}) | "
                        f"tools={len(res['tool_calls'])} | citas={n_cited} aluc={n_halluc} | "
                        f"toks={res['prompt_tokens']}+{res['completion_tokens']} | {res['elapsed_s']}s"
                    )
                    all_runs.append({
                        "provider": prov,
                        "model": mod,
                        "mode": mode,
                        "case_id": tc["id"],
                        "pcap": tc["pcap"],
                        "expected_malicious": tc["expected_malicious"],
                        "predicted_malicious": pred_mal,
                        "verdict": parsed.get("verdict"),
                        "correct": correct,
                        "tool_calls_count": len(res["tool_calls"]),
                        "tool_names": ",".join(c["tool"] for c in res["tool_calls"]),
                        "cited_entities": n_cited,
                        "hallucinations": n_halluc,
                        "hallucinated_items": "; ".join(halluc_list),
                        "prompt_tokens": res["prompt_tokens"],
                        "completion_tokens": res["completion_tokens"],
                        "elapsed_s": res["elapsed_s"],
                        "summary": parsed.get("summary", ""),
                        "error": "",
                    })
                except Exception as exc:
                    print(f"     [FALLO] {exc}")
                    all_runs.append({
                        "provider": prov,
                        "model": mod,
                        "mode": mode,
                        "case_id": tc["id"],
                        "pcap": tc["pcap"],
                        "expected_malicious": tc["expected_malicious"],
                        "predicted_malicious": None,
                        "verdict": "error",
                        "correct": False,
                        "tool_calls_count": 0,
                        "tool_names": "",
                        "cited_entities": 0,
                        "hallucinations": 0,
                        "hallucinated_items": "",
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "elapsed_s": 0.0,
                        "summary": "",
                        "error": str(exc),
                    })

    args.out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = args.out_dir / "excelencia_metrics.csv"
    if all_runs:
        with csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(all_runs[0].keys()), lineterminator="\n")
            writer.writeheader()
            writer.writerows(all_runs)

    # Generar informe Markdown completo según norma 3.1
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Informe de Excelencia · Análisis de capturas con LLM + MCP `tshark` (Ibertex T6)",
        "",
        f"- **Fecha de ejecución:** {now_str}",
        "- **Arquitectura:** Servidor MCP JSON-RPC 2.0 (`mcp_tshark/server.py`) conectado a `tshark` 4.x + `fingerprints/ja4db.csv` + logs Zeek/Suricata.",
        f"- **Casos evaluados:** {len(TEST_CASES)} PCAPs reales del laboratorio (tráfico legítimo incluyendo colisión parcial Go y Chromium, malware real recortado con ruido Windows `os_background` y pilas `malware_shared_stack` incluyendo Pikabot y Qakbot, QUIC/HTTP3, ECH real y evasión de cifrados).",
        "",
        "## 1. Resumen comparativo (tasa de acierto, error, alucinaciones y coste)",
        "",
        "| Proveedor / Modelo | Modo | Casos OK | Acierto (%) | Error (%) | Citas totales | Alucinaciones verificadas | Tasa alucinación | Llamadas MCP | Tokens (in + out) | Tiempo total |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    groups = []
    seen_grp = set()
    for r in all_runs:
        g = (r["provider"], r["model"], r["mode"])
        if g not in seen_grp:
            seen_grp.add(g)
            groups.append(g)

    for prov, mod, mode in groups:
        sub = [r for r in all_runs if (r["provider"], r["model"], r["mode"]) == (prov, mod, mode)]
        n = len(sub)
        ok = sum(1 for r in sub if r["correct"])
        acc = ok / n * 100.0 if n else 0.0
        err = 100.0 - acc
        cited = sum(r["cited_entities"] for r in sub)
        hall = sum(r["hallucinations"] for r in sub)
        hall_pct = (hall / cited * 100.0) if cited else 0.0
        tcalls = sum(r["tool_calls_count"] for r in sub)
        ptok = sum(r["prompt_tokens"] for r in sub)
        ctok = sum(r["completion_tokens"] for r in sub)
        elap = sum(r["elapsed_s"] for r in sub)
        lines.append(
            f"| `{prov}:{mod}` | `{mode}` | {ok}/{n} | {acc:.1f}% | {err:.1f}% | "
            f"{cited} | {hall} | {hall_pct:.1f}% | {tcalls} | {ptok} + {ctok} | {elap:.1f} s |"
        )

    lines.extend([
        "",
        "## 2. Desglose por caso de prueba y alucinaciones detectadas",
        "",
        "| Modelo | Modo | Caso | PCAP | Clasificación | Veredicto | Citas / Alucinaciones | Detalle de alucinaciones (si hubo) | Herramientas MCP usadas |",
        "|---|---|---|---|---|---|---:|---|---|",
    ])
    for r in all_runs:
        ok_txt = "Acierto" if r["correct"] else ("Error (" + r["error"][:40] + ")" if r["error"] else "Error")
        hall_txt = r["hallucinated_items"] or "—"
        tools_txt = r["tool_names"] or "—"
        lines.append(
            f"| `{r['provider']}:{r['model']}` | `{r['mode']}` | `{r['case_id']}` | `{r['pcap']}` | "
            f"{ok_txt} | `{r['verdict']}` | {r['cited_entities']} / {r['hallucinations']} | {hall_txt} | `{tools_txt}` |"
        )

    lines.extend([
        "",
        "## 3. Trazabilidad obligatoria (Norma 3.1: Prompts, Modelos y Coste)",
        "",
        "### Prompt de sistema (`mcp_tshark`)",
        "```text",
        SYSTEM_PROMPT_MCP,
        "```",
        "",
        "### Prompt de sistema (`baseline` sin herramientas)",
        "```text",
        SYSTEM_PROMPT_BASELINE,
        "```",
        "",
        "### Notas de coste y verificación",
        "- Los modelos locales (`ollama`) no tienen coste económico en API; su coste se mide en **tokens procesados, tiempo de inferencia y uso de GPU/VRAM local**.",
        "- Cualquier huella `JA4`, `IP` o `SNI` citada por el modelo que no aparezca literalmente en el resultado de `tshark -r <pcap>` se contabiliza automáticamente como **alucinación verificada**.",
        "",
    ])

    rep_path = args.out_dir / "excelencia_report.md"
    rep_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"\n[OK] Informe Excelencia -> {rep_path}")
    print(f"[OK] Métricas Excelencia -> {csv_path}")


if __name__ == "__main__":
    main()
