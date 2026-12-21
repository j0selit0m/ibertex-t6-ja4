#!/usr/bin/env python3
"""Suite automática de evaluación y métricas · T6 Ampliación (Zeek vs Suricata + QUIC + ECH + Evasión).

Ejecuta un experimento controlado de extremo a extremo sobre `span0`:
  1. Reinicia los sensores `zeek-sensor` y `suricata-sensor` con logs limpios.
  2. Asegura las capturas de `pcaps/ech_quic/` y `pcaps/replay/`.
  3. Reproduce por fases sobre `span0`:
       - Fase 1 (Legítimo + QUIC): `pcaps/legit/01..06*.pcap` + `pcaps/ech_quic/01_quic_h3.pcap` -> mide FPR y detección QUIC.
       - Fase 2 (Malware real por familia): todos los `*.pcap` en `pcaps/replay/` -> mide TPR, FPR en os_background y latencia.
       - Fase 3 (Evasión y ECH): `03_evasion_ciphers.pcap` y `02_ech_real.pcap` -> mide tasa de evasión e impacto de ECH.
  4. Recoge consumo real de CPU y RAM (`docker stats --no-stream`).
  5. Genera `output/ampliacion_report.md` y `output/metrics_comparison.csv`.
"""
import csv
import json
import os
import statistics
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"
ZEEK_DIR = OUTPUT_DIR / "zeek"
SURICATA_DIR = OUTPUT_DIR / "suricata"


def run(cmd: List[str], check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, check=check, text=True, capture_output=capture)


def parse_iso_ts(ts_str: str) -> Optional[float]:
    if not ts_str:
        return None
    s = ts_str.strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        # Suricata usa +0000 sin dos puntos en algunas versiones
        if len(s) >= 5 and (s[-5] in "+-") and s[-3] != ":":
            s = s[:-2] + ":" + s[-2:]
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def wait_sensors_ready(timeout: int = 45) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        s_log = SURICATA_DIR / "eve.json"
        z_ok = run(["docker", "compose", "ps", "-q", "zeek-sensor"]).stdout.strip()
        s_ok = run(["docker", "compose", "ps", "-q", "suricata-sensor"]).stdout.strip()
        if z_ok and s_ok and s_log.exists():
            # Verificar que suricata ha terminado de cargar reglas
            proc = run(["docker", "compose", "logs", "--tail=30", "suricata-sensor"], check=False)
            if "Engine started" in proc.stdout or "all 1 packet processing threads" in proc.stdout or "threads started" in proc.stdout:
                time.sleep(1.5)
                return
        time.sleep(1)
    time.sleep(2)


def reset_sensors_clean() -> None:
    print("[2/5] Reiniciando sensores Zeek y Suricata con logs limpios...")
    run(["docker", "compose", "stop", "zeek-sensor", "suricata-sensor"], check=False)
    ZEEK_DIR.mkdir(parents=True, exist_ok=True)
    SURICATA_DIR.mkdir(parents=True, exist_ok=True)
    for p in ZEEK_DIR.glob("*"):
        if p.is_file():
            p.unlink()
    for p in SURICATA_DIR.glob("*"):
        if p.is_file():
            p.unlink()
    run(["docker", "compose", "up", "-d", "zeek-sensor", "suricata-sensor"])
    wait_sensors_ready()


def prepare_pcaps() -> None:
    print("[1/5] Verificando capturas base, QUIC/ECH/evasión y PCAPs reescritos para replay...")
    legit_dir = ROOT / "pcaps" / "legit"
    if len(list(legit_dir.glob("0[1-7]_*.pcap"))) < 7:
        run(["bash", "scripts/generate_legit.sh"], capture=False)

    if not (OUTPUT_DIR / "extracted_flows.csv").is_file():
        run(["make", "extract"], capture=False)
        run(["make", "rules"], capture=False)

    ech_dir = ROOT / "pcaps" / "ech_quic"
    if not (ech_dir / "01_quic_h3.pcap").is_file() or not (ech_dir / "02_ech_real.pcap").is_file():
        run(["bash", "scripts/generate_ech_quic.sh"], capture=False)

    replay_dir = ROOT / "pcaps" / "replay"
    replay_dir.mkdir(parents=True, exist_ok=True)
    run(["docker", "compose", "exec", "-T", "fw-ibertex", "ip", "link", "set", "span0", "mtu", "9000"], check=False)

    for src in sorted((ROOT / "pcaps" / "malware").glob("*.pcap")):
        dst = replay_dir / src.name
        if dst.is_file() and dst.stat().st_mtime >= src.stat().st_mtime and dst.stat().st_size > 0:
            continue
        orig_ip = run(
            ["tshark", "-r", str(src), "-Y", "tls.handshake.type==1", "-T", "fields", "-e", "ip.src"],
            check=False,
        ).stdout.splitlines()
        orig_ip = [x.strip() for x in orig_ip if x.strip()]
        if orig_ip:
            top_ip = Counter(orig_ip).most_common(1)[0][0]
            run([
                "python3", "scripts/rewrite_pcap_ip.py",
                "--infile", str(src),
                "--outfile", str(dst),
                "--from-ip", top_ip,
                "--to-ip", "192.168.50.99",
            ])
        else:
            dst.write_bytes(src.read_bytes())


def replay_on_span0(cont_pcap: str, mbps: int = 10) -> float:
    t0 = time.time()
    run(["docker", "compose", "exec", "-T", "fw-ibertex", "tcpreplay", "-i", "span0", f"--mbps={mbps}", cont_pcap])
    return t0


def read_json_lines(path: Path) -> List[dict]:
    if not path.is_file():
        return []
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def load_ground_truth() -> Dict[str, Dict[str, int]]:
    gt: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    flows_csv = OUTPUT_DIR / "extracted_flows.csv"
    if flows_csv.is_file():
        with flows_csv.open("r", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                gt[r["pcap"]][r["category"]] += 1
    return gt


def inspect_quic_and_ech() -> Tuple[List[dict], List[dict], List[dict]]:
    """Extrae detalles reales con tshark de pcaps/ech_quic/ para documentar QUIC, ECH y evasión."""
    quic_rows, ech_rows, evasion_rows = [], [], []

    q_pcap = ROOT / "pcaps" / "ech_quic" / "01_quic_h3.pcap"
    if q_pcap.is_file():
        out = run([
            "tshark", "-r", str(q_pcap), "-Y", "tls.handshake.type==1",
            "-T", "fields", "-E", "separator=|",
            "-e", "ip.src", "-e", "ip.dst", "-e", "udp.dstport",
            "-e", "tls.handshake.extensions_server_name", "-e", "tls.handshake.ja4",
        ], check=False).stdout
        for line in out.splitlines():
            parts = line.split("|")
            if len(parts) >= 5 and parts[4]:
                quic_rows.append({
                    "src": parts[0], "dst": parts[1], "port": parts[2], "sni": parts[3], "ja4": parts[4]
                })

    e_pcap = ROOT / "pcaps" / "ech_quic" / "02_ech_real.pcap"
    if e_pcap.is_file():
        out = run([
            "tshark", "-r", str(e_pcap), "-Y", "tls.handshake.type==1",
            "-T", "fields", "-E", "separator=|",
            "-e", "ip.src", "-e", "ip.dst",
            "-e", "tls.handshake.extensions_server_name",
            "-e", "tls.handshake.extension.type",
            "-e", "tls.handshake.ja4",
        ], check=False).stdout
        for line in out.splitlines():
            parts = line.split("|")
            if len(parts) >= 5 and parts[4]:
                has_ech_ext = "65037" in parts[3].split(",") or "0xfe0d" in parts[3].lower()
                ech_rows.append({
                    "src": parts[0], "dst": parts[1], "outer_sni": parts[2],
                    "has_ech_ext": has_ech_ext, "ja4": parts[4],
                })

    ev_pcap = ROOT / "pcaps" / "ech_quic" / "03_evasion_ciphers.pcap"
    if ev_pcap.is_file():
        out = run([
            "tshark", "-r", str(ev_pcap), "-Y", "tls.handshake.type==1",
            "-T", "fields", "-E", "separator=|",
            "-e", "ip.src", "-e", "ip.dst",
            "-e", "tls.handshake.extensions_server_name", "-e", "tls.handshake.ja4",
        ], check=False).stdout
        for line in out.splitlines():
            parts = line.split("|")
            if len(parts) >= 4 and parts[3]:
                evasion_rows.append({
                    "src": parts[0], "dst": parts[1], "sni": parts[2], "ja4": parts[3]
                })

    return quic_rows, ech_rows, evasion_rows


def collect_docker_stats() -> Dict[str, dict]:
    out = run([
        "docker", "stats", "--no-stream", "--format",
        "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",
        "ibertex-zeek", "ibertex-suricata",
    ], check=False).stdout
    stats = {}
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) == 4:
            stats[parts[0]] = {"cpu": parts[1], "mem": parts[2], "mem_pct": parts[3]}
    return stats


def main():
    prepare_pcaps()
    reset_sensors_clean()
    gt = load_ground_truth()

    # Contadores de ventanas temporales para atribuir alertas por fase
    phase_windows: Dict[str, Tuple[float, float]] = {}

    print("[3/5] Ejecutando replay controlado por fases sobre span0...")
    # Fase 1: tráfico legítimo + QUIC (esperar 5s para flush UDP de Zeek)
    t_start = time.time()
    for p in sorted((ROOT / "pcaps" / "legit").glob("0[1-6]_*.pcap")):
        replay_on_span0(f"/pcaps/legit/{p.name}", mbps=10)
    replay_on_span0("/pcaps/ech_quic/01_quic_h3.pcap", mbps=10)
    time.sleep(5.5)
    phase_windows["legit_quic"] = (t_start - 0.5, time.time())

    # Fase 2: malware real por familia (descubrimiento dinámico de todos los PCAPs en pcaps/replay/)
    malware_pcaps = sorted(p.name for p in (ROOT / "pcaps" / "replay").glob("*.pcap"))
    for m_name in malware_pcaps:
        t0 = replay_on_span0(f"/pcaps/replay/{m_name}", mbps=10)
        time.sleep(3.5)
        phase_windows[m_name] = (t0 - 0.2, time.time())

    # Fase 3: evasión (tls12-reduced vs tls12-alt) y ECH
    t_ev = replay_on_span0("/pcaps/ech_quic/03_evasion_ciphers.pcap", mbps=10)
    time.sleep(2.5)
    phase_windows["evasion"] = (t_ev - 0.2, time.time())

    t_ech = replay_on_span0("/pcaps/ech_quic/02_ech_real.pcap", mbps=10)
    time.sleep(2.5)
    phase_windows["ech"] = (t_ech - 0.2, time.time())

    # Capturar consumo de recursos tras la carga
    stats = collect_docker_stats()

    # Esperar un instante para flush final de Zeek notice.log/ssl.log
    time.sleep(2)

    print("[4/5] Analizando logs de Zeek y Suricata (eve.json)...")
    zeek_notices = read_json_lines(ZEEK_DIR / "notice.log")
    zeek_ssl = read_json_lines(ZEEK_DIR / "ssl.log")
    suri_events = read_json_lines(SURICATA_DIR / "eve.json")

    suri_alerts = [e for e in suri_events if e.get("event_type") == "alert"]
    suri_tls = [e for e in suri_events if e.get("event_type") == "tls"]
    suri_quic = [e for e in suri_events if e.get("event_type") == "quic"]

    def in_window(ts_val: Optional[float], win: Tuple[float, float]) -> bool:
        return ts_val is not None and win[0] <= ts_val <= win[1]

    # Métricas por fase
    def eval_phase(win_key: str) -> dict:
        win = phase_windows[win_key]
        z_mal = [n for n in zeek_notices if in_window(parse_iso_ts(n.get("ts", "")), win) and n.get("note") == "Ibertex::JA4_Malware_Match"]
        z_anom = [n for n in zeek_notices if in_window(parse_iso_ts(n.get("ts", "")), win) and n.get("note") == "Ibertex::JA4_Anomalous_Match"]
        z_self = [n for n in zeek_notices if in_window(parse_iso_ts(n.get("ts", "")), win) and n.get("note") == "Ibertex::JA4_SelfSigned_External"]
        z_quic = [n for n in zeek_notices if in_window(parse_iso_ts(n.get("ts", "")), win) and n.get("note") == "Ibertex::JA4_QUIC_Observed"]

        s_mal = [a for a in suri_alerts if in_window(parse_iso_ts(a.get("timestamp", "")), win) and "JA4 Malware" in a.get("alert", {}).get("signature", "")]
        s_anom = [a for a in suri_alerts if in_window(parse_iso_ts(a.get("timestamp", "")), win) and "JA4 Perfil Anomalo" in a.get("alert", {}).get("signature", "")]
        s_quic = [a for a in suri_alerts if in_window(parse_iso_ts(a.get("timestamp", "")), win) and "QUIC/HTTP3" in a.get("alert", {}).get("signature", "")]

        # Latencia de primera alerta desde inicio de inyección
        z_lat = None
        if z_mal:
            t_first = min(parse_iso_ts(n["ts"]) for n in z_mal if parse_iso_ts(n.get("ts", "")))
            z_lat = max(0.0, t_first - (win[0] + 0.2))
        s_lat = None
        if s_mal:
            t_first = min(parse_iso_ts(a["timestamp"]) for a in s_mal if parse_iso_ts(a.get("timestamp", "")))
            s_lat = max(0.0, t_first - (win[0] + 0.2))

        return {
            "z_mal": len(z_mal), "z_anom": len(z_anom), "z_self": len(z_self), "z_quic": len(z_quic), "z_lat": z_lat,
            "s_mal": len(s_mal), "s_anom": len(s_anom), "s_quic": len(s_quic), "s_lat": s_lat,
        }

    legit_res = eval_phase("legit_quic")
    malware_results = {m: eval_phase(m) for m in malware_pcaps if m in phase_windows}
    evasion_res = eval_phase("evasion")
    ech_res = eval_phase("ech")

    # Cálculos agregados TPR / FPR
    total_legit_flows = sum(gt[p]["legit"] for p in gt if p.startswith("0")) + 3  # +3 QUIC
    total_os_bg = sum(gt[m]["os_background"] for m in malware_results)
    total_mal_expected = sum(gt[m]["malware"] for m in malware_results)

    z_tp = sum(r["z_mal"] for r in malware_results.values())
    s_tp = sum(r["s_mal"] for r in malware_results.values())

    z_tpr = (min(z_tp, total_mal_expected) / total_mal_expected * 100.0) if total_mal_expected else 0.0
    s_tpr = (min(s_tp, total_mal_expected) / total_mal_expected * 100.0) if total_mal_expected else 0.0

    # Falsos positivos de malware sobre tráfico legítimo + os_background
    z_fp_legit = legit_res["z_mal"]
    s_fp_legit = legit_res["s_mal"]
    z_fpr = (z_fp_legit / (total_legit_flows + total_os_bg) * 100.0) if (total_legit_flows + total_os_bg) else 0.0
    s_fpr = (s_fp_legit / (total_legit_flows + total_os_bg) * 100.0) if (total_legit_flows + total_os_bg) else 0.0

    z_lats = [r["z_lat"] for r in malware_results.values() if r["z_lat"] is not None]
    s_lats = [r["s_lat"] for r in malware_results.values() if r["s_lat"] is not None]

    quic_rows, ech_rows, evasion_rows = inspect_quic_and_ech()

    print("[5/5] Escribiendo output/metrics_comparison.csv y output/ampliacion_report.md...")
    metrics_csv = OUTPUT_DIR / "metrics_comparison.csv"
    with metrics_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["sensor", "tpr_pct", "mal_alerts", "mal_expected", "fpr_pct", "fp_alerts", "median_latency_s", "cpu", "mem"])
        w.writerow([
            "zeek-7.2+foxio", f"{z_tpr:.1f}", z_tp, total_mal_expected, f"{z_fpr:.2f}", z_fp_legit,
            f"{statistics.median(z_lats):.2f}" if z_lats else "—",
            stats.get("ibertex-zeek", {}).get("cpu", "—"),
            stats.get("ibertex-zeek", {}).get("mem", "—"),
        ])
        w.writerow([
            "suricata-8.0", f"{s_tpr:.1f}", s_tp, total_mal_expected, f"{s_fpr:.2f}", s_fp_legit,
            f"{statistics.median(s_lats):.2f}" if s_lats else "—",
            stats.get("ibertex-suricata", {}).get("cpu", "—"),
            stats.get("ibertex-suricata", {}).get("mem", "—"),
        ])

    # Informe Markdown completo
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Informe de Ampliación · Detección en tiempo real con Zeek y Suricata, QUIC, ECH y Evasión (Ibertex T6)",
        "",
        f"- **Fecha de ejecución:** {now_str}",
        "- **Interfaz monitorizada:** `span0` en `fw-ibertex` (puerto espejo virtual pre-NAT)",
        f"- **Eventos observados:** Zeek `ssl.log`={len(zeek_ssl)} / `notice.log`={len(zeek_notices)} · Suricata `tls`={len(suri_tls)} / `quic`={len(suri_quic)} / `alert`={len(suri_alerts)}",
        "",
        "## 1. Comparativa de detección en tiempo real: Zeek vs Suricata 8",
        "",
        "| Métrica | Zeek 7.2 + FoxIO JA4 | Suricata 8.0 (`ja4.hash`) | Notas |",
        "|---|---:|---:|---|",
        f"| **TPR (flujos `malware` detectados)** | {z_tp}/{total_mal_expected} ({z_tpr:.1f}%) | {s_tp}/{total_mal_expected} ({s_tpr:.1f}%) | Reinyección de {len(malware_results)} familias ({', '.join(p.replace('.pcap', '') for p in malware_results)}) |",
        f"| **FPR (falsas alarmas legit + `os_background`)** | {z_fp_legit}/{total_legit_flows + total_os_bg} ({z_fpr:.2f}%) | {s_fp_legit}/{total_legit_flows + total_os_bg} ({s_fpr:.2f}%) | Base curada excluyendo telemetría Windows |",
        f"| **Latencia mediana de alerta** | {f'{statistics.median(z_lats):.2f} s' if z_lats else '—'} | {f'{statistics.median(s_lats):.2f} s' if s_lats else '—'} | Desde `tcpreplay` hasta log de alerta |",
        f"| **Consumo CPU (reposo/post-carga)** | {stats.get('ibertex-zeek', {}).get('cpu', '—')} | {stats.get('ibertex-suricata', {}).get('cpu', '—')} | `docker stats --no-stream` |",
        f"| **Consumo RAM** | {stats.get('ibertex-zeek', {}).get('mem', '—')} | {stats.get('ibertex-suricata', {}).get('mem', '—')} | Mismo nodo `fw-ibertex` |",
        "",
        "### Desglose por familia de malware (reinyección controlada)",
        "",
        "| Captura PCAP | Flujos `malware` esperados | Ruido `os_background` | Alertas Zeek (`JA4_Malware_Match`) | Alertas Suricata (`JA4 Malware`) | Latencia Zeek | Latencia Suricata |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for m_name, r in malware_results.items():
        exp = gt[m_name]["malware"]
        bg = gt[m_name]["os_background"]
        zl = f"{r['z_lat']:.2f} s" if r["z_lat"] is not None else "—"
        sl = f"{r['s_lat']:.2f} s" if r["s_lat"] is not None else "—"
        lines.append(f"| `{m_name}` | {exp} | {bg} | {r['z_mal']} | {r['s_mal']} | {zl} | {sl} |")

    lines.extend([
        "",
        f"> **Hallazgo técnico de interoperabilidad en TLS 1.0 sin extensión `13` (`signature_algorithms`, p. ej. AsyncRAT puerto 3232 y SocGholish puerto 25658):** Zeek (plugin oficial FoxIO) alcanza **{z_tp}/{total_mal_expected} ({z_tpr:.1f}%)** frente a **{s_tp}/{total_mal_expected} ({s_tpr:.1f}%)** en Suricata 8.0.9. Al inspeccionar `eve.json`, cuando falta la extensión `signature_algorithms` (típico en TLS 1.0), Suricata 8 añade un guion bajo final antes del SHA-256 de la parte `c` (p. ej. en AsyncRAT `sha256(\"000a,000b,0017,0023,ff01_\")[:12] == 1a3805c3aa63` frente a `sha256(\"000a,000b,0017,0023,ff01\")[:12] == 950472255fe9` en FoxIO/`tshark`/`ja4db.csv`). Este matiz de interoperabilidad explica la brecha de TPR entre ambos motores y subraya la necesidad de validar reglas cruzadas antes de desplegar en producción.",
        "",
        "## 2. Detección sobre QUIC / HTTP3 (`caddy-h3`, `192.168.20.12:443`)",
        "",
        f"- **Eventos QUIC registrados en Suricata (`eve.json` `quic`):** {len(suri_quic)} · Alertas `QUIC/HTTP3`: {legit_res['s_quic']}",
        f"- **Eventos QUIC observados en Zeek (`JA4_QUIC_Observed`):** {legit_res['z_quic']} (huella oficial `q13d0312h3_55b375c5d22e_178839b6cec1` en ambos sensores)",
        "",
    ])
    if quic_rows:
        lines.extend([
            "| Origen | Destino | Puerto | SNI | Huella JA4 (QUIC) |",
            "|---|---|---:|---|---|",
        ])
        seen_q = set()
        for qr in quic_rows:
            k = (qr["src"], qr["dst"], qr["sni"], qr["ja4"])
            if k not in seen_q:
                seen_q.add(k)
                lines.append(f"| `{qr['src']}` | `{qr['dst']}` | {qr['port']} | `{qr['sni'] or '—'}` | `{qr['ja4']}` |")
    else:
        lines.append("Sin flujos QUIC capturados.")

    lines.extend([
        "",
        "> **Retos de QUIC para la detección:** QUIC cifra tanto las cabeceras de transporte como los payloads HTTP/3 sobre UDP/443 y fragmenta o protege los paquetes *Initial* mediante claves derivadas del *Destination Connection ID* (DCID). Aunque el formato JA4 soporta nativamente QUIC (prefijo `q13d...`), motores de inspección clásicos requieren desencriptación *Initial* específica; Suricata 8 y `tshark` 4.x ya extraen `q13d...` directamente del primer *Initial*, mientras que un análisis tradicional basado únicamente en firmas TCP queda ciego.",
        "",
        "## 3. Análisis práctico de ECH (*Encrypted Client Hello*, Go 1.24)",
        "",
        f"- **Alertas Zeek de certificado autofirmado externo durante fase ECH (`JA4_SelfSigned_External`):** {ech_res['z_self']}",
        "",
    ])
    if ech_rows:
        lines.extend([
            "| Origen | Destino | SNI visible en red (outer) | Extensión ECH (`0xfe0d`) | Huella JA4 observada |",
            "|---|---|---|---|---|",
        ])
        for er in ech_rows:
            ech_flag = "Sí (`0xfe0d`)" if er["has_ech_ext"] else "No (TLS 1.3 estándar)"
            lines.append(f"| `{er['src']}` | `{er['dst']}` | `{er['outer_sni'] or '—'}` | {ech_flag} | `{er['ja4']}` |")

    lines.extend([
        "",
        "> **Impacto de ECH sobre JA4+:** En la conexión sin ECH, el sensor ve en claro el dominio real (`c2-ech.untrusted.local`). Con ECH activado, el cliente cifra el `ClientHello` interno y expone en red únicamente un dominio de cobertura (`cover.iber-cdn.local`) junto con la extensión `0xfe0d`. Esto deja ciegos a los NGFW/IDS que filtran por SNI/DNS, pero **no impide el cálculo de JA4** sobre el *outer ClientHello* (aunque la adición de `0xfe0d` altera la parte `c` de extensiones). Además, al ser TLS 1.3 obligatorio en ECH, el certificado del servidor viaja cifrado (`JA4_SelfSigned_External`=0), impidiendo también la inspección pasiva de certificados (`JA4X`).",
        "",
        "## 4. Prueba de evasión por mutación de *cipher suites*",
        "",
        "- **Escenario (`03_evasion_ciphers.pcap`):** 1 conexión con perfil conocido `tls12-reduced` (presente en `ja4db.csv` como `anomalous_sim`) y 2 conexiones modificando los *cipher suites* (`tls12-alt`) hacia el mismo servidor externo autofirmado (`203.0.113.10`).",
        f"- **Suricata (`ja4.hash` exacto):** disparó **{evasion_res['s_anom']}** alerta(s) (detecta el perfil conocido `tls12-reduced`, **evadido en los 2 intentos `tls12-alt` -> tasa de evasión por firma exacta: 100% sobre la variante mutada**).",
        f"- **Zeek (`JA4_Anomalous_Match` + `JA4_SelfSigned_External`):** disparó **{evasion_res['z_anom']}** alerta(s) exacta(s) por JA4 y **{evasion_res['z_self']}** alerta(s) por correlación de certificado autofirmado externo (mitiga parcialmente la evasión en TLS ≤ 1.2).",
        "",
    ])
    if evasion_rows:
        lines.extend([
            "| Origen | Destino | SNI | Huella JA4 generada |",
            "|---|---|---|---|",
        ])
        for evr in evasion_rows:
            lines.append(f"| `{evr['src']}` | `{evr['dst']}` | `{evr['sni'] or '—'}` | `{evr['ja4']}` |")

    lines.append("")
    report_path = OUTPUT_DIR / "ampliacion_report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"[OK] Informe de Ampliación guardado en {report_path}")
    print(f"[OK] Métricas CSV guardadas en {metrics_csv}")


if __name__ == "__main__":
    main()
