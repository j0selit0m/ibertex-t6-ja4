#!/usr/bin/env python3
"""Servidor MCP (Model Context Protocol, JSON-RPC 2.0 sobre stdio) para análisis de PCAPs con tshark.

Expone 6 herramientas seguras (solo lectura dentro del repositorio Ibertex) para que un LLM
inspeccione tráfico cifrado TLS/QUIC, extraiga huellas JA4/JA3, detecte ECH y certificados
autofirmados, consulte `fingerprints/ja4db.csv` y correlacione alertas de Zeek/Suricata.
"""
import csv
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List


ROOT = Path(__file__).resolve().parent.parent
PCAPS_DIR = (ROOT / "pcaps").resolve()
DB_PATH = ROOT / "fingerprints" / "ja4db.csv"
ZEEK_NOTICE = ROOT / "output" / "zeek" / "notice.log"
SURICATA_EVE = ROOT / "output" / "suricata" / "eve.json"

PROTOCOL_VERSION = "2024-11-05"


def find_tshark() -> str:
    found = shutil.which("tshark")
    if found:
        return found
    win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if win_default.is_file():
        return str(win_default)
    raise FileNotFoundError("No se encontró 'tshark' en PATH ni en C:\\Program Files\\Wireshark\\tshark.exe")


def safe_pcap_path(pcap_rel: str) -> Path:
    """Resuelve una ruta relativa dentro de `pcaps/` impidiendo path traversal."""
    cleaned = pcap_rel.strip().lstrip("/\\")
    if cleaned.startswith("pcaps/") or cleaned.startswith("pcaps\\"):
        cleaned = cleaned[6:]
    candidate = (PCAPS_DIR / cleaned).resolve()
    try:
        candidate.relative_to(PCAPS_DIR)
    except ValueError as exc:
        raise ValueError(f"Ruta fuera de pcaps/ no permitida: {pcap_rel}") from exc
    if candidate.is_file():
        return candidate
    # Si el LLM omitió la subcarpeta (ej. '03_evasion_ciphers.pcap'), buscarla en subcarpetas
    for sub in ("legit", "malware", "ech_quic"):
        alt = (PCAPS_DIR / sub / Path(cleaned).name).resolve()
        if alt.is_file():
            return alt
    raise FileNotFoundError(f"PCAP no encontrado: {pcap_rel}")


def run_tshark(args: List[str], timeout: int = 60) -> str:
    tshark = find_tshark()
    env = os.environ.copy()
    # Evitar avisos de permisos en perfiles de usuario bajo sandbox Windows
    if os.name == "nt" and not (Path(env.get("APPDATA", "")) / "Wireshark").exists():
        tmp_cfg = ROOT / "output" / ".ws_tmp"
        tmp_cfg.mkdir(parents=True, exist_ok=True)
        env["APPDATA"] = str(tmp_cfg)
    proc = subprocess.run(
        [tshark, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        check=False,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or f"tshark falló con código {proc.returncode}")
    return proc.stdout


def tool_list_pcaps(_: Dict[str, Any]) -> Dict[str, Any]:
    items = []
    for sub in ("legit", "malware", "ech_quic"):
        folder = PCAPS_DIR / sub
        if not folder.is_dir():
            continue
        for p in sorted(folder.glob("*.pcap*")):
            if p.name.startswith("."):
                continue
            items.append({
                "pcap": f"{sub}/{p.name}",
                "category_folder": sub,
                "size_bytes": p.stat().st_size,
            })
    return {"pcaps": items, "total": len(items)}


def tool_pcap_overview(args: Dict[str, Any]) -> Dict[str, Any]:
    pcap = safe_pcap_path(args["pcap"])
    out = run_tshark([
        "-r", str(pcap), "-n", "-T", "fields", "-E", "separator=|",
        "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "udp.dstport", "-e", "tls.handshake.type",
    ])
    total_pkts = 0
    ch_count = 0
    ip_pairs = Counter()
    dst_ports = Counter()
    for line in out.splitlines():
        total_pkts += 1
        parts = line.split("|")
        if len(parts) < 5:
            continue
        src, dst, tcp_p, udp_p, hs_type = [x.strip() for x in parts[:5]]
        if src and dst:
            ip_pairs[f"{src} -> {dst}"] += 1
        if tcp_p:
            dst_ports[f"tcp/{tcp_p}"] += 1
        if udp_p:
            dst_ports[f"udp/{udp_p}"] += 1
        if "1" in hs_type.split(","):
            ch_count += 1
    return {
        "pcap": args["pcap"],
        "total_packets": total_pkts,
        "tls_quic_client_hellos": ch_count,
        "top_ip_conversations": [{"pair": k, "packets": v} for k, v in ip_pairs.most_common(12)],
        "top_dst_ports": [{"port": k, "packets": v} for k, v in dst_ports.most_common(10)],
    }


def tool_extract_tls_quic_flows(args: Dict[str, Any]) -> Dict[str, Any]:
    pcap = safe_pcap_path(args["pcap"])
    limit = int(args.get("limit", 30))
    out = run_tshark([
        "-r", str(pcap), "-n", "-Y", "tls.handshake.type==1",
        "-T", "fields", "-E", "separator=|",
        "-e", "tcp.stream",
        "-e", "udp.stream",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "udp.dstport",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.extensions_alpn_str",
        "-e", "tls.handshake.version",
        "-e", "tls.handshake.ja4",
        "-e", "tls.handshake.ja3",
        "-e", "tls.handshake.extension.type",
    ])
    grouped: Dict[tuple, dict] = {}
    total_ch = 0
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 12:
            continue
        t_st, u_st, src, dst, tp, up, sni, alpn, ver, ja4, ja3, exts = [x.strip() for x in parts[:12]]
        proto = "udp" if u_st and not t_st else "tcp"
        stream = u_st if proto == "udp" else t_st
        port = up if proto == "udp" else tp
        ech_present = "65037" in exts.split(",") or "0xfe0d" in exts.lower()
        total_ch += 1
        key = (proto, src, dst, port, sni or "", alpn or "", ja4 or "", ech_present)
        if key not in grouped:
            grouped[key] = {
                "proto": proto,
                "src_ip": src,
                "dst_ip": dst,
                "dst_port": port,
                "sni": sni or None,
                "alpn": alpn or None,
                "ja4": ja4 or None,
                "ech_extension_0xfe0d": ech_present,
                "flow_count": 1,
                "sample_streams": [stream] if stream else [],
                "unique_ja3": {ja3} if ja3 else set(),
            }
        else:
            g = grouped[key]
            g["flow_count"] += 1
            if stream and len(g["sample_streams"]) < 3 and stream not in g["sample_streams"]:
                g["sample_streams"].append(stream)
            if ja3:
                g["unique_ja3"].add(ja3)

    flows = []
    for g in list(grouped.values())[:limit]:
        ja3_set = g.pop("unique_ja3")
        g["unique_ja3_count"] = len(ja3_set)
        g["sample_ja3"] = next(iter(ja3_set), None)
        flows.append(g)

    return {
        "pcap": args["pcap"],
        "total_client_hellos": total_ch,
        "grouped_profiles": len(flows),
        "flows": flows,
    }


def tool_lookup_ja4_db(args: Dict[str, Any]) -> Dict[str, Any]:
    query = (args.get("ja4") or "").strip()
    if not DB_PATH.is_file():
        return {"error": f"No existe {DB_PATH}"}
    exact = []
    bc_matches = []
    q_parts = query.split("_")
    q_bc = "_".join(q_parts[1:3]) if len(q_parts) == 3 else ""

    with DB_PATH.open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            r_ja4 = (row.get("ja4") or "").strip()
            r_parts = r_ja4.split("_")
            r_bc = "_".join(r_parts[1:3]) if len(r_parts) == 3 else ""
            if r_ja4 == query:
                exact.append(row)
            elif q_bc and r_bc == q_bc:
                bc_matches.append(row)

    return {
        "query": query,
        "exact_matches": exact,
        "same_tls_library_bc_matches": bc_matches,
    }


def tool_inspect_stream_handshake(args: Dict[str, Any]) -> Dict[str, Any]:
    pcap = safe_pcap_path(args["pcap"])
    proto = (args.get("proto") or "tcp").lower()
    stream_id = str(args["stream"]).strip()
    flt = f"{'udp' if proto == 'udp' else 'tcp'}.stream=={int(stream_id)} && tls.handshake"
    out = run_tshark([
        "-r", str(pcap), "-n", "-Y", flt,
        "-T", "fields", "-E", "separator=|",
        "-e", "tls.handshake.type",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tls.handshake.ja4",
        "-e", "tls.handshake.ciphersuite",
        "-e", "x509sat.uTF8String",
        "-e", "x509sat.printableString",
    ])
    records = []
    for line in out.splitlines()[:20]:
        parts = line.split("|")
        if len(parts) < 7:
            continue
        records.append({
            "handshake_types": parts[0],
            "src_ip": parts[1],
            "dst_ip": parts[2],
            "ja4": parts[3] or None,
            "ciphersuites": parts[4][:180] if parts[4] else None,
            "cert_utf8_fields": parts[5][:200] if parts[5] else None,
            "cert_printable_fields": parts[6][:200] if parts[6] else None,
        })
    return {"pcap": args["pcap"], "proto": proto, "stream": stream_id, "handshake_records": records}


def tool_query_sensor_alerts(args: Dict[str, Any]) -> Dict[str, Any]:
    ip_flt = (args.get("ip") or "").strip()
    ja4_flt = (args.get("ja4") or "").strip()
    limit = int(args.get("limit", 15))

    zeek_hits = []
    if ZEEK_NOTICE.is_file():
        for line in ZEEK_NOTICE.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ip_flt and ip_flt not in (obj.get("src", ""), obj.get("dst", "")):
                continue
            if ja4_flt and ja4_flt not in obj.get("msg", "") and ja4_flt != obj.get("sub", ""):
                continue
            zeek_hits.append({
                "ts": obj.get("ts"),
                "note": obj.get("note"),
                "src": obj.get("src"),
                "dst": obj.get("dst"),
                "msg": obj.get("msg"),
            })
            if len(zeek_hits) >= limit:
                break

    suri_hits = []
    if SURICATA_EVE.is_file():
        for line in SURICATA_EVE.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("event_type") != "alert":
                continue
            if ip_flt and ip_flt not in (obj.get("src_ip", ""), obj.get("dest_ip", "")):
                continue
            tls_ja4 = (obj.get("tls") or {}).get("ja4", "")
            sig = (obj.get("alert") or {}).get("signature", "")
            if ja4_flt and ja4_flt != tls_ja4 and ja4_flt not in sig:
                continue
            suri_hits.append({
                "timestamp": obj.get("timestamp"),
                "src_ip": obj.get("src_ip"),
                "dest_ip": obj.get("dest_ip"),
                "signature": sig,
                "ja4": tls_ja4 or None,
            })
            if len(suri_hits) >= limit:
                break

    return {"zeek_notices": zeek_hits, "suricata_alerts": suri_hits}


TOOLS = [
    {
        "name": "list_pcaps",
        "description": "Lista los archivos PCAP disponibles en el laboratorio Ibertex (legit, malware, ech_quic).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "pcap_overview",
        "description": "Devuelve un resumen rápido con tshark (total de paquetes, nº de ClientHello TLS/QUIC, pares IP y puertos destino).",
        "inputSchema": {
            "type": "object",
            "properties": {"pcap": {"type": "string", "description": "Ruta relativa dentro de pcaps/, ej. 'malware/lumma.pcap'"}},
            "required": ["pcap"],
        },
    },
    {
        "name": "extract_tls_quic_flows",
        "description": "Ejecuta tshark para extraer los flujos ClientHello TLS/QUIC de un PCAP (src_ip, dst_ip, dst_port, sni, alpn, ja4, ja3, extensión ECH 0xfe0d).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pcap": {"type": "string", "description": "Ruta relativa dentro de pcaps/, ej. 'legit/04_go_http_deleg.pcap'"},
                "limit": {"type": "integer", "description": "Máximo de flujos únicos a devolver (por defecto 40)"},
            },
            "required": ["pcap"],
        },
    },
    {
        "name": "lookup_ja4_db",
        "description": "Consulta una huella JA4 en la base curada fingerprints/ja4db.csv, devolviendo coincidencias exactas y colisiones de librería TLS (mismo b_c).",
        "inputSchema": {
            "type": "object",
            "properties": {"ja4": {"type": "string", "description": "Huella JA4 completa (ej. t13i140900_cbb2034c60b8_e7c285222651)"}},
            "required": ["ja4"],
        },
    },
    {
        "name": "inspect_stream_handshake",
        "description": "Inspecciona un stream TCP o UDP concreto con tshark para ver cipher suites y campos X.509 del certificado del servidor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pcap": {"type": "string", "description": "Ruta relativa dentro de pcaps/"},
                "stream": {"type": "string", "description": "Número de tcp.stream o udp.stream"},
                "proto": {"type": "string", "enum": ["tcp", "udp"], "description": "Protocolo de transporte"},
            },
            "required": ["pcap", "stream"],
        },
    },
    {
        "name": "query_sensor_alerts",
        "description": "Consulta las alertas reales registradas en Zeek (notice.log) y Suricata (eve.json) filtrando por IP o JA4.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "description": "Filtro opcional por IP"},
                "ja4": {"type": "string", "description": "Filtro opcional por JA4"},
                "limit": {"type": "integer", "description": "Límite de alertas por sensor"},
            },
        },
    },
]

TOOL_HANDLERS = {
    "list_pcaps": tool_list_pcaps,
    "pcap_overview": tool_pcap_overview,
    "extract_tls_quic_flows": tool_extract_tls_quic_flows,
    "lookup_ja4_db": tool_lookup_ja4_db,
    "inspect_stream_handshake": tool_inspect_stream_handshake,
    "query_sensor_alerts": tool_query_sensor_alerts,
}


def handle_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ibertex-tshark-mcp", "version": "1.0.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        handler = TOOL_HANDLERS.get(name)
        if not handler:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Herramienta desconocida: {name}"},
            }
        try:
            res = handler(args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Método no soportado: {method}"}}


def main():
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
