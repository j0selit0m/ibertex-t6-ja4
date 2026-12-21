#!/usr/bin/env python3
"""Extractor y curador de huellas JA4/JA4+ (Nivel Mínimo · Ibertex T6).

Funcionalidades:
  1. Extracción nativa con `tshark` (Wireshark 4.x): JA4, JA4_r, JA3, SNI, ALPN, tcp.stream.
  2. Extracción de JA4S y JA4X mediante FoxIO `ja4.py -J` (emparejando por stream y dirección
     servidor->cliente) con respaldo nativo de `tshark` para JA4S.
  3. Curación automática de ruido de fondo del SO en PCAPs de malware:
       - `malware`              : flujos maliciosos de alta confianza
       - `malware_shared_stack` : pilas Windows/WinHTTP usadas por malware y también por el SO
       - `os_background`        : telemetría pura de Windows/Microsoft/Edge en el PCAP de sandbox
  4. Generación limpia (LF) de `fingerprints/ja4db.csv` y `output/extracted_flows.csv`.
  5. Informe analítico `output/summary_report.md` con:
       - Decodificación de la parte legible `a`
       - Contraste con la base pública FoxIO JA4DB (con caché local)
       - Colisiones exactas (`a_b_c`) y colisiones parciales de librería (`b_c`, `b`, `c`)
       - Estabilidad JA3 vs JA4 (aleatorización de extensiones)
       - Desglose por captura y SNI
"""
import argparse
import csv
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Dict, List, Set, Tuple


DB_COLUMNS = [
    "ja4",
    "ja4s",
    "ja4x",
    "label",
    "category",
    "protocol",
    "source_pcap",
    "first_seen",
    "notes",
]

FLOW_COLUMNS = [
    "pcap",
    "category",
    "label",
    "stream",
    "src_ip",
    "dst_ip",
    "dst_port",
    "sni",
    "alpn",
    "ja4",
    "ja4_r",
    "ja3",
    "ja4s",
    "ja4x",
]

# Sufijos SNI de telemetría/SO Windows habituales en PCAPs de sandbox (Malware-Traffic-Analysis)
OS_BACKGROUND_SNI_SUFFIXES = (
    "microsoft.com",
    "msedge.net",
    "bing.com",
    "msn.com",
    "microsoftonline.com",
    "windows.com",
    "windows.net",
    "windowsupdate.com",
    "office.com",
    "office.net",
    "office365.com",
    "live.com",
    "skype.com",
    "azureedge.net",
    "azurefd.us",
    "akamaized.net",
    "nelreports.net",
    "footprintdns.com",
    "digicert.com",
    "dropboxusercontent.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "nvidia.com",
)


def is_os_background_sni(sni: str) -> bool:
    s = (sni or "").strip().lower().rstrip(".")
    if not s:
        return False
    return any(s == suf or s.endswith("." + suf) for suf in OS_BACKGROUND_SNI_SUFFIXES)


def detect_tshark_fields() -> Set[str]:
    if not shutil.which("tshark"):
        sys.exit("ERROR: 'tshark' no está instalado o no está en el PATH.")
    proc = subprocess.run(
        ["tshark", "-G", "fields"],
        capture_output=True,
        text=True,
        check=False,
    )
    fields: Set[str] = set()
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            fields.add(parts[2])
    return fields


def decode_ja4_a(ja4: str) -> str:
    if not ja4 or "_" not in ja4:
        return "formato no estándar"
    part_a = ja4.split("_", 1)[0]
    if len(part_a) < 10:
        return part_a
    proto_map = {"t": "TCP/TLS", "q": "QUIC", "d": "DTLS"}
    ver_map = {
        "13": "TLS 1.3",
        "12": "TLS 1.2",
        "11": "TLS 1.1",
        "10": "TLS 1.0",
        "s3": "SSL 3.0",
        "s2": "SSL 2.0",
        "00": "Desconocida",
    }
    proto = proto_map.get(part_a[0], part_a[0])
    ver = ver_map.get(part_a[1:3], part_a[1:3])
    sni = "SNI dominio" if part_a[3] == "d" else ("IP sin SNI" if part_a[3] == "i" else part_a[3])
    ciphers = part_a[4:6]
    exts = part_a[6:8]
    alpn = part_a[8:10]
    return f"{proto}, {ver}, {sni}, {ciphers} ciphers, {exts} exts, ALPN={alpn}"


def infer_label(pcap_path: Path, category: str) -> str:
    cleaned = re.sub(r"^\d+_", "", pcap_path.stem)
    if category == "malware" and pcap_path.parent.name not in ("malware", "pcaps"):
        return f"{pcap_path.parent.name}_{cleaned}"
    return cleaned


def alpn_two_chars(alpn_raw: str) -> str:
    alpn = (alpn_raw or "").split(",")[0].strip()
    if not alpn:
        return "00"
    if len(alpn) == 1:
        return alpn + alpn
    return f"{alpn[0]}{alpn[-1]}"


def extract_ja4s_native(pcap: Path) -> Dict[str, str]:
    """Calcula JA4S nativamente desde tshark (ServerHello, tls.handshake.type == 2) por tcp.stream."""
    cmd = [
        "tshark",
        "-n",
        "-r",
        str(pcap),
        "-Y",
        "tls.handshake.type == 2",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "tcp.stream",
        "-e",
        "tls.handshake.version",
        "-e",
        "tls.handshake.extensions.supported_version",
        "-e",
        "tls.handshake.ciphersuite",
        "-e",
        "tls.handshake.extension.type",
        "-e",
        "tls.handshake.extensions_alpn_str",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    ver_map = {
        "0x0304": "13",
        "0x0303": "12",
        "0x0302": "11",
        "0x0301": "10",
        "0x0300": "s3",
    }
    by_stream: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        vals = line.split("\t")
        vals += [""] * (6 - len(vals))
        stream, legacy_ver, sup_ver, cipher_raw, exts_raw, alpn_raw = [v.strip() for v in vals[:6]]
        if not stream or not cipher_raw:
            continue
        # TLS 1.3 anuncia supported_version=0x0304 en extensión 0x002b
        ver_hex = (sup_ver.split(",")[0] if sup_ver else legacy_ver.split(",")[0]).lower()
        ver = ver_map.get(ver_hex, "00")
        try:
            cipher_hex = f"{int(cipher_raw.split(',')[0], 0):04x}"
        except ValueError:
            continue

        ext_list: List[str] = []
        if exts_raw:
            for e in exts_raw.split(","):
                e = e.strip()
                if not e:
                    continue
                try:
                    ext_list.append(f"{int(e, 0):04x}")
                except ValueError:
                    continue
        ext_count = min(len(ext_list), 99)
        alpn_code = alpn_two_chars(alpn_raw)
        if ext_list:
            ext_hash = hashlib.sha256(",".join(ext_list).encode("ascii")).hexdigest()[:12]
        else:
            ext_hash = "000000000000"
        by_stream[stream] = f"t{ver}{ext_count:02d}{alpn_code}_{cipher_hex}_{ext_hash}"
    return by_stream


def _der_read_tlv(buf: bytes, pos: int) -> Tuple[int, bytes, int]:
    """Lee un elemento ASN.1 DER (tag, value_bytes, next_pos)."""
    if pos >= len(buf):
        raise ValueError("EOF DER")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise ValueError("EOF longitud DER")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        num_octets = first & 0x7F
        if num_octets == 0 or pos + num_octets > len(buf):
            raise ValueError("Longitud DER inválida")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > len(buf):
        raise ValueError("Valor DER truncado")
    return tag, buf[pos:end], end


def _der_children(buf: bytes) -> List[Tuple[int, bytes]]:
    items: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(buf):
        tag, val, pos = _der_read_tlv(buf, pos)
        items.append((tag, val))
    return items


def _extract_name_oids(name_der: bytes) -> List[str]:
    """Extrae los OIDs en hex (payload de tag 0x06) de un X.509 Name en orden de aparición."""
    oids: List[str] = []
    for set_tag, set_val in _der_children(name_der):
        if set_tag != 0x31:
            continue
        for seq_tag, seq_val in _der_children(set_val):
            if seq_tag != 0x30:
                continue
            elems = _der_children(seq_val)
            if elems and elems[0][0] == 0x06:
                oids.append(elems[0][1].hex())
    return oids


def _extract_ext_oids(exts_explicit_der: bytes) -> List[str]:
    """Extrae los OIDs en hex de las extensiones X.509 v3 ([3] EXPLICIT SEQUENCE)."""
    oids: List[str] = []
    outer = _der_children(exts_explicit_der)
    if not outer or outer[0][0] != 0x30:
        return oids
    for ext_tag, ext_val in _der_children(outer[0][1]):
        if ext_tag != 0x30:
            continue
        elems = _der_children(ext_val)
        if elems and elems[0][0] == 0x06:
            oids.append(elems[0][1].hex())
    return oids


def compute_ja4x_from_der(cert_der: bytes) -> str:
    """Calcula la huella oficial FoxIO JA4X a partir de un certificado X.509 en DER."""
    tag, cert_seq, _ = _der_read_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("Certificado X.509 no comienza por SEQUENCE")
    cert_children = _der_children(cert_seq)
    if not cert_children or cert_children[0][0] != 0x30:
        raise ValueError("TBSCertificate ausente")
    tbs = _der_children(cert_children[0][1])

    idx = 0
    # version [0] EXPLICIT es opcional (ausente en X.509 v1)
    if tbs and tbs[0][0] == 0xA0:
        idx = 1
    # Estructura TBSCertificate: serial(idx), sigAlg(idx+1), issuer(idx+2), validity(idx+3), subject(idx+4)
    if len(tbs) <= idx + 4:
        raise ValueError("TBSCertificate incompleto")

    issuer_oids = _extract_name_oids(tbs[idx + 2][1])
    subject_oids = _extract_name_oids(tbs[idx + 4][1])
    ext_oids: List[str] = []
    for child_tag, child_val in tbs[idx + 5 :]:
        if child_tag == 0xA3:
            ext_oids = _extract_ext_oids(child_val)
            break

    def _hash_oids(oids: List[str]) -> str:
        if not oids:
            return "000000000000"
        return hashlib.sha256(",".join(oids).encode("ascii")).hexdigest()[:12]

    return f"{_hash_oids(issuer_oids)}_{_hash_oids(subject_oids)}_{_hash_oids(ext_oids)}"


def extract_ja4x_native(pcap: Path) -> Dict[str, str]:
    """Extrae JA4X del certificado hoja (servidor) en flujos TLS <= 1.2 por tcp.stream."""
    cmd = [
        "tshark",
        "-n",
        "-r",
        str(pcap),
        "-Y",
        "tls.handshake.certificate",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
        "-e",
        "tcp.stream",
        "-e",
        "tls.handshake.certificate",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    by_stream: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        vals = line.split("\t")
        if len(vals) < 2:
            continue
        stream = vals[0].strip()
        cert_hex = vals[1].strip().split(",")[0].replace(":", "")
        if not stream or not cert_hex or stream in by_stream:
            continue
        try:
            cert_der = bytes.fromhex(cert_hex)
            by_stream[stream] = compute_ja4x_from_der(cert_der)
        except Exception:
            continue
    return by_stream


def run_foxio_ja4(pcap: Path, foxio_script: Path) -> Tuple[Dict[str, Dict[str, str]], Dict[Tuple[str, str], Dict[str, str]]]:
    """Ejecuta FoxIO ja4.py -J y devuelve índices por stream y por par de IPs (ambos sentidos)."""
    by_stream: Dict[str, Dict[str, str]] = {}
    by_pair: Dict[Tuple[str, str], Dict[str, str]] = {}
    if not foxio_script.is_file():
        return by_stream, by_pair

    proc = subprocess.run(
        [sys.executable, str(foxio_script), str(pcap.resolve()), "-J"],
        cwd=str(foxio_script.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err_preview = (proc.stderr or proc.stdout).strip().splitlines()[:2]
        print(f"    [aviso] FoxIO ja4.py en {pcap.name}: {' | '.join(err_preview)}", file=sys.stderr)
        return by_stream, by_pair

    objects = []
    text = proc.stdout.strip()
    if not text:
        return by_stream, by_pair
    try:
        parsed = json.loads(text)
        objects = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                objects.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    for obj in objects:
        stream = str(obj.get("stream", "")).strip()
        src = str(obj.get("src") or obj.get("source_ip") or "").strip()
        dst = str(obj.get("dst") or obj.get("destination_ip") or "").strip()
        ja4s = str(obj.get("JA4S") or obj.get("ja4s") or "").strip()
        ja4x_val = obj.get("JA4X") or obj.get("ja4x") or ""
        if isinstance(ja4x_val, list):
            ja4x = str(ja4x_val[0]).strip() if ja4x_val else ""
        else:
            ja4x = str(ja4x_val).strip()
        if ja4s.lower() in ("n/a", "none"):
            ja4s = ""
        if ja4x.lower() in ("n/a", "none"):
            ja4x = ""
        if not (ja4s or ja4x):
            continue

        if stream:
            rec = by_stream.setdefault(stream, {"ja4s": "", "ja4x": ""})
            if ja4s and not rec["ja4s"]:
                rec["ja4s"] = ja4s
            if ja4x and not rec["ja4x"]:
                rec["ja4x"] = ja4x
        if src and dst:
            # Guardar ambos sentidos porque ServerHello y Certificate viajan servidor -> cliente
            for pair in ((src, dst), (dst, src)):
                rec = by_pair.setdefault(pair, {"ja4s": "", "ja4x": ""})
                if ja4s and not rec["ja4s"]:
                    rec["ja4s"] = ja4s
                if ja4x and not rec["ja4x"]:
                    rec["ja4x"] = ja4x

    return by_stream, by_pair


def run_tshark(pcap: Path, supported_fields: Set[str]) -> List[Dict[str, str]]:
    if "tls.handshake.ja4" not in supported_fields:
        sys.exit(
            "ERROR: tu versión de tshark no soporta 'tls.handshake.ja4'. "
            "Se requiere Wireshark/tshark >= 4.2."
        )

    want_fields = [
        ("stream", "tcp.stream"),
        ("src_ip", "ip.src"),
        ("dst_ip", "ip.dst"),
        ("tcp_dport", "tcp.dstport"),
        ("udp_dport", "udp.dstport"),
        ("sni", "tls.handshake.extensions_server_name"),
        ("alpn", "tls.handshake.extensions_alpn_str"),
        ("ja4", "tls.handshake.ja4"),
    ]
    if "tls.handshake.ja4_r" in supported_fields:
        want_fields.append(("ja4_r", "tls.handshake.ja4_r"))
    if "tls.handshake.ja3" in supported_fields:
        want_fields.append(("ja3", "tls.handshake.ja3"))

    cmd = [
        "tshark",
        "-n",
        "-r",
        str(pcap),
        "-Y",
        "tls.handshake.ja4",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for _, field in want_fields:
        cmd.extend(["-e", field])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print(f"  [aviso] tshark devolvió error en {pcap.name}: {proc.stderr.strip()}", file=sys.stderr)

    rows = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        vals = line.split("\t")
        vals += [""] * (len(want_fields) - len(vals))
        rec = {key: vals[idx].strip() for idx, (key, _) in enumerate(want_fields)}
        if not rec.get("ja4"):
            continue
        tcp_port = rec.pop("tcp_dport", "")
        udp_port = rec.pop("udp_dport", "")
        rec["dst_port"] = tcp_port or udp_port or ""
        rec.setdefault("ja4_r", "")
        rec.setdefault("ja3", "")
        rec["ja4s"] = ""
        rec["ja4x"] = ""
        rows.append(rec)
    return rows


def lookup_foxio_db(ja4_hashes: List[str], cache_path: Path) -> Dict[str, List[str]]:
    """Consulta la base pública oficial FoxIO JA4DB (ja4db.com) con caché local y soporte gzip."""
    data = None
    if cache_path.is_file():
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            data = None

    if data is None:
        endpoints = [
            "https://ja4db.com/api/read/",
            "https://ja4db.com/api/download/",
        ]
        last_err = None
        for url in endpoints:
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "Mozilla/5.0 (compatible; Ibertex-T6-Academic-Research)",
                        "Accept": "application/json",
                        "Accept-Encoding": "gzip",
                    },
                )
                with urllib.request.urlopen(req, timeout=45) as resp:
                    raw_bytes = resp.read()
                    if resp.headers.get("Content-Encoding", "").lower() == "gzip" or raw_bytes[:2] == b"\x1f\x8b":
                        raw_bytes = gzip.decompress(raw_bytes)
                    raw_text = raw_bytes.decode("utf-8")
                    data = json.loads(raw_text)
                    cache_path.parent.mkdir(parents=True, exist_ok=True)
                    cache_path.write_text(raw_text, encoding="utf-8")
                    print(f"  [OK] Base FoxIO JA4DB descargada ({len(data)} entradas) -> {cache_path}")
                    break
            except Exception as exc:
                last_err = exc
        if data is None:
            print(f"  [aviso] No se pudo consultar ja4db.com ({last_err}); omitiendo contraste online.")
            return {}

    index: Dict[str, List[str]] = defaultdict(list)
    for entry in data:
        if not isinstance(entry, dict):
            continue
        fp = entry.get("ja4_fingerprint") or entry.get("ja4_fingerprint_string") or entry.get("ja4")
        if not fp:
            continue
        parts = [p for p in (entry.get("application"), entry.get("library"), entry.get("os")) if p]
        desc = " / ".join(parts) if parts else (entry.get("notes") or "verificado")
        if desc not in index[fp]:
            index[fp].append(desc)

    matches = {h: index[h][:3] for h in ja4_hashes if h in index}
    print(f"  [OK] Coincidencias en FoxIO JA4DB: {len(matches)}/{len(ja4_hashes)} huellas únicas")
    return matches


def curate_malware_categories(all_flows: List[Dict[str, str]]) -> None:
    """Clasifica flujos dentro de PCAPs de malware para separar ruido de fondo del SO.

    Reglas:
      - Si una huella en PCAPs de malware SOLO aparece en SNIs de telemetría/SO Windows
        (microsoft.com, msedge.net, bing.com, msn.com, etc.) -> `os_background`.
      - Si aparece TANTO en dominios maliciosos/C2/exfiltración como en telemetría Windows
        (p. ej. WinHTTP/Schannel compartido) -> `malware_shared_stack`.
      - Si aparece exclusivamente en destinos no-SO (o IP directa sin SNI) -> `malware`.
    """
    mal_ja4_bg: Dict[str, bool] = defaultdict(bool)
    mal_ja4_non_bg: Dict[str, bool] = defaultdict(bool)

    for f in all_flows:
        if f["category"] != "malware":
            continue
        if is_os_background_sni(f["sni"]):
            mal_ja4_bg[f["ja4"]] = True
        else:
            mal_ja4_non_bg[f["ja4"]] = True

    for f in all_flows:
        if f["category"] != "malware":
            continue
        h = f["ja4"]
        if mal_ja4_bg[h] and not mal_ja4_non_bg[h]:
            f["category"] = "os_background"
        elif mal_ja4_bg[h] and mal_ja4_non_bg[h]:
            f["category"] = "malware_shared_stack"


def collect_pcaps(directory: Path) -> List[Path]:
    if not directory.is_dir():
        return []
    pcaps = []
    for ext in ("*.pcap", "*.pcapng", "*.cap"):
        pcaps.extend(directory.rglob(ext))
    return sorted(set(pcaps))


def save_db(db_path: Path, records: Dict[Tuple[str, str, str], Dict[str, str]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cat_order = {"malware": 0, "anomalous_sim": 1, "malware_shared_stack": 2, "legit": 3, "os_background": 4}
    ordered = sorted(
        records.values(),
        key=lambda r: (cat_order.get(r["category"], 9), r["label"], r["ja4"]),
    )
    with db_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=DB_COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(ordered)


def write_markdown_report(
    out_path: Path,
    flows: List[Dict[str, str]],
    db_records: Dict[Tuple[str, str, str], Dict[str, str]],
    foxio_matches: Dict[str, List[str]],
) -> None:
    ja4_to_labels: Dict[str, Set[str]] = defaultdict(set)
    ja4_to_cats: Dict[str, Set[str]] = defaultdict(set)
    bc_to_entries: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    b_to_entries: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    c_to_entries: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)

    pcap_ja3: Dict[str, Set[str]] = defaultdict(set)
    pcap_ja4: Dict[str, Set[str]] = defaultdict(set)
    pcap_counts: Dict[str, int] = defaultdict(int)
    cat_counts: Dict[str, int] = defaultdict(int)

    for f in flows:
        h = f["ja4"]
        ja4_to_labels[h].add(f["label"])
        ja4_to_cats[h].add(f["category"])
        cat_counts[f["category"]] += 1
        pcap_counts[f["pcap"]] += 1
        pcap_ja4[f["pcap"]].add(h)
        if f["ja3"]:
            pcap_ja3[f["pcap"]].add(f["ja3"])
        parts = h.split("_")
        if len(parts) == 3:
            bc_to_entries[f"{parts[1]}_{parts[2]}"].add((f["label"], f["category"], h))
            b_to_entries[parts[1]].add((f["label"], f["category"], h))
            c_to_entries[parts[2]].add((f["label"], f["category"], h))

    exact_collisions = {h: sorted(lbls) for h, lbls in ja4_to_labels.items() if len(lbls) > 1}
    bc_collisions = {
        bc: sorted(entries)
        for bc, entries in bc_to_entries.items()
        if len({e[0] for e in entries}) > 1
    }

    lines = [
        "# Informe de extracción y curación JA4/JA4+ (Nivel Mínimo · Ibertex T6)",
        "",
        f"- **Fecha:** {date.today().isoformat()}",
        f"- **Flujos ClientHello analizados:** {len(flows)}",
        f"- **Huellas JA4 únicas detectadas:** {len(ja4_to_labels)}",
        f"- **Distribución de flujos por categoría:** "
        + ", ".join(f"`{k}`={v}" for k, v in sorted(cat_counts.items())),
        f"- **Colisiones exactas (`a_b_c`):** {len(exact_collisions)} · **Colisiones de librería (`b_c`):** {len(bc_collisions)}",
        "",
        "## 1. Base de huellas curada (`fingerprints/ja4db.csv`)",
        "",
        "| Categoría | Etiqueta | JA4 | Decodificación (`a`) | JA4S | JA4X | FoxIO JA4DB |",
        "|---|---|---|---|---|---|---|",
    ]

    cat_order = {"malware": 0, "anomalous_sim": 1, "malware_shared_stack": 2, "legit": 3, "os_background": 4}
    for rec in sorted(
        db_records.values(),
        key=lambda r: (cat_order.get(r["category"], 9), r["label"], r["ja4"]),
    ):
        fox = ", ".join(foxio_matches.get(rec["ja4"], [])) or "—"
        lines.append(
            f"| `{rec['category']}` | `{rec['label']}` | `{rec['ja4']}` | "
            f"{decode_ja4_a(rec['ja4'])} | `{rec['ja4s'] or '—'}` | "
            f"`{rec['ja4x'] or '—'}` | {fox} |"
        )

    lines.extend([
        "",
        "> **Nota sobre `JA4X` y TLS 1.3:** en TLS 1.3 el mensaje `Certificate` del servidor viaja cifrado, por lo que `JA4X` solo es observable pasivamente en conexiones TLS 1.2 o anteriores (ej. `custom_tls_ext`, `openssl_sclient` TLS 1.2, `asyncrat` TLS 1.0).",
        "",
        "## 2. Análisis de colisiones (exactas y por librería TLS)",
        "",
        "### 2.1 Colisiones exactas (`a_b_c` idéntico)",
        "",
    ])
    if exact_collisions:
        lines.append("| Huella JA4 | Etiquetas | Categorías |")
        lines.append("|---|---|---|")
        for h, lbls in sorted(exact_collisions.items()):
            cats = ", ".join(sorted(ja4_to_cats[h]))
            lines.append(f"| `{h}` | {', '.join(f'`{x}`' for x in lbls)} | `{cats}` |")
    else:
        lines.append("Sin colisiones exactas.")

    lines.extend([
        "",
        "### 2.2 Colisiones de librería TLS (`b_c` idéntico — mismos ciphers y extensiones)",
        "",
    ])
    if bc_collisions:
        lines.append("| Sub-huella `b_c` | Etiquetas y huellas JA4 que comparten pila TLS |")
        lines.append("|---|---|")
        for bc, entries in sorted(bc_collisions.items()):
            desc = "; ".join(f"`{lbl}` [{cat}] (`{h}`)" for lbl, cat, h in entries)
            lines.append(f"| `{bc}` | {desc} |")
    else:
        lines.append("Sin colisiones parciales `b_c`.")

    # Colisiones en parte `b` (ciphers) o `c` (extensiones) entre legit y malware/anomalous
    cross_partial = []
    for part_name, mapping in (("ciphers `b`", b_to_entries), ("extensiones `c`", c_to_entries)):
        for subhash, entries in sorted(mapping.items()):
            labels_set = {e[0] for e in entries}
            cats_set = {e[1] for e in entries}
            if len(labels_set) > 1 and ("legit" in cats_set) and (cats_set - {"legit"}):
                desc = ", ".join(sorted({f"`{e[0]}` [{e[1]}]" for e in entries}))
                cross_partial.append((part_name, subhash, desc))

    if cross_partial:
        lines.extend([
            "",
            "### 2.3 Solapamiento parcial entre tráfico legítimo y malware/SO (`b` o `c` compartidos)",
            "",
            "| Componente | Hash | Etiquetas implicadas |",
            "|---|---|---|",
        ])
        for pname, sh, desc in cross_partial:
            lines.append(f"| {pname} | `{sh}` | {desc} |")

    lines.extend([
        "",
        "## 3. Estabilidad JA3 vs JA4 por captura (aleatorización de extensiones)",
        "",
        "| Captura PCAP | Flujos | JA3 únicos | JA4 únicos | Observación |",
        "|---|---:|---:|---:|---|",
    ])
    for pcap_name in sorted(pcap_counts):
        n_flows = pcap_counts[pcap_name]
        n_ja3 = len(pcap_ja3[pcap_name])
        n_ja4 = len(pcap_ja4[pcap_name])
        if n_ja3 > n_ja4 and n_ja4 > 0:
            obs = "JA3 cambia por aleatorización de extensiones; JA4 permanece estable"
        elif n_ja4 > 1:
            obs = "Múltiples perfiles TLS (ej. SNI vs IP o TLS 1.2 vs 1.3)"
        else:
            obs = "Huella estable"
        lines.append(f"| `{pcap_name}` | {n_flows} | {n_ja3} | {n_ja4} | {obs} |")

    lines.extend([
        "",
        "## 4. Desglose por captura, categoría curada y SNI",
        "",
        "| Captura PCAP | Categoría | Destino (IP:puerto) | SNI | JA4 | JA4S | Flujos |",
        "|---|---|---|---|---|---|---:|",
    ])
    grouped: Dict[Tuple[str, str, str, str, str, str], int] = defaultdict(int)
    for f in flows:
        dst = f"{f['dst_ip']}:{f['dst_port']}" if f["dst_port"] else f["dst_ip"]
        grouped[(f["pcap"], f["category"], dst, f["sni"] or "—", f["ja4"], f["ja4s"] or "—")] += 1
    for (pcap_name, cat, dst, sni, ja4, ja4s), cnt in sorted(grouped.items()):
        lines.append(f"| `{pcap_name}` | `{cat}` | `{dst}` | `{sni}` | `{ja4}` | `{ja4s}` | {cnt} |")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Extractor y curador JA4/JA4+ para T6 (Ibertex)")
    parser.add_argument("--legit-dir", type=Path, default=Path("pcaps/legit"))
    parser.add_argument("--malware-dir", type=Path, default=Path("pcaps/malware"))
    parser.add_argument("--db", type=Path, default=Path("fingerprints/ja4db.csv"))
    parser.add_argument("--out", type=Path, default=Path("output"))
    parser.add_argument("--foxio-script", type=Path, default=Path("/opt/ja4/python/ja4.py"))
    parser.add_argument("--lookup-foxio", action="store_true", help="Contrastar huellas con ja4db.com")
    parser.add_argument("--no-curate", action="store_true", help="Desactivar clasificación de ruido os_background")
    args = parser.parse_args()

    supported_fields = detect_tshark_fields()
    use_foxio = args.foxio_script.is_file()
    print(f"[extract] tshark listo. FoxIO ja4.py: {'sí (' + str(args.foxio_script) + ')' if use_foxio else 'no (usando tshark nativo)'}")

    inputs: List[Tuple[Path, str]] = []
    for p in collect_pcaps(args.legit_dir):
        cat = "anomalous_sim" if "custom_tls" in p.stem else "legit"
        inputs.append((p, cat))
    for p in collect_pcaps(args.malware_dir):
        inputs.append((p, "malware"))

    if not inputs:
        print("[AVISO] No se encontraron archivos PCAP en pcaps/legit ni en pcaps/malware.")
        sys.exit(0)

    all_flows: List[Dict[str, str]] = []

    for pcap, category in inputs:
        label = infer_label(pcap, category)
        print(f"  -> Procesando [{category}] {pcap} (etiqueta: {label})")
        rows = run_tshark(pcap, supported_fields)
        native_ja4s = extract_ja4s_native(pcap)
        native_ja4x = extract_ja4x_native(pcap)
        fox_by_stream, fox_by_pair = run_foxio_ja4(pcap, args.foxio_script) if use_foxio else ({}, {})

        for r in rows:
            stream = r.get("stream", "")
            fox = fox_by_stream.get(stream) or fox_by_pair.get((r["src_ip"], r["dst_ip"])) or {}
            r["ja4s"] = fox.get("ja4s") or native_ja4s.get(stream, "")
            r["ja4x"] = fox.get("ja4x") or native_ja4x.get(stream, "")
            r["pcap"] = pcap.name
            r["category"] = category
            r["label"] = label
            all_flows.append(r)

    if not args.no_curate:
        curate_malware_categories(all_flows)

    # Construir base de huellas limpia (reconstruida desde los PCAPs actuales)
    today = date.today().isoformat()
    db_records: Dict[Tuple[str, str, str], Dict[str, str]] = {}
    for r in all_flows:
        proto = "quic" if r["ja4"].startswith("q") else "tls"
        key = (r["ja4"], r["label"], r["category"])
        if key not in db_records:
            db_records[key] = {
                "ja4": r["ja4"],
                "ja4s": r["ja4s"],
                "ja4x": r["ja4x"],
                "label": r["label"],
                "category": r["category"],
                "protocol": proto,
                "source_pcap": r["pcap"],
                "first_seen": today,
                "notes": decode_ja4_a(r["ja4"]),
            }
        else:
            if r["ja4s"] and not db_records[key]["ja4s"]:
                db_records[key]["ja4s"] = r["ja4s"]
            if r["ja4x"] and not db_records[key]["ja4x"]:
                db_records[key]["ja4x"] = r["ja4x"]

    # Guardar flujos detallados (LF)
    args.out.mkdir(parents=True, exist_ok=True)
    flows_csv = args.out / "extracted_flows.csv"
    with flows_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FLOW_COLUMNS, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(all_flows)

    # Guardar base de huellas curada (LF)
    save_db(args.db, db_records)

    # Contraste online con FoxIO JA4DB (con caché local)
    unique_ja4 = sorted({r["ja4"] for r in db_records.values()})
    cache_path = args.out / "foxio_ja4db_cache.json"
    foxio_matches = lookup_foxio_db(unique_ja4, cache_path) if args.lookup_foxio else {}

    # Informe Markdown
    report_path = args.out / "summary_report.md"
    write_markdown_report(report_path, all_flows, db_records, foxio_matches)

    print("")
    print(f"[OK] Flujos extraídos   : {len(all_flows)} -> {flows_csv}")
    print(f"[OK] Base curada        : {len(db_records)} entradas -> {args.db}")
    print(f"[OK] Informe analítico  : {report_path}")
    ja4s_n = sum(1 for r in db_records.values() if r["ja4s"])
    ja4x_n = sum(1 for r in db_records.values() if r["ja4x"])
    print(f"[OK] Cobertura JA4+     : JA4S en {ja4s_n}/{len(db_records)} entradas · JA4X en {ja4x_n}/{len(db_records)} entradas")
    if not collect_pcaps(args.malware_dir):
        print("[NOTA] Aún no hay PCAPs en pcaps/malware/. Añade capturas públicas y vuelve a lanzar 'make extract'.")


if __name__ == "__main__":
    main()
