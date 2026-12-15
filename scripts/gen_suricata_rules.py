#!/usr/bin/env python3
"""Generador automático de reglas Suricata 8 (`ja4.hash`) a partir de `fingerprints/ja4db.csv`.

Reglas generadas:
  - `malware`       -> alerta crítica (`classtype:trojan-activity`)
  - `anomalous_sim` -> alerta de anomalía (`classtype:policy-violation`)
  - Regla de visibilidad QUIC/HTTP3 (`ja4.hash` comenzando por `q`)
  Nota: `os_background`, `malware_shared_stack` y `legit` se excluyen de alertas de malware
  para evitar falsos positivos sobre tráfico legítimo o telemetría de Windows.
"""
import argparse
import csv
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Generar reglas Suricata 8 JA4 desde ja4db.csv")
    parser.add_argument("--db", type=Path, default=Path("fingerprints/ja4db.csv"))
    parser.add_argument("--out", type=Path, default=Path("lab/sensors/suricata/rules/ibertex-ja4.rules"))
    args = parser.parse_args()

    if not args.db.is_file():
        raise SystemExit(f"ERROR: No existe {args.db}")

    prio = {"malware": 0, "anomalous_sim": 1, "malware_shared_stack": 2, "legit": 3, "os_background": 4}
    entries = {}
    with args.db.open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            ja4 = (row.get("ja4") or "").strip()
            cat = (row.get("category") or "").strip()
            lbl = (row.get("label") or "").strip()
            if not ja4:
                continue
            if ja4 not in entries:
                entries[ja4] = {"category": cat, "labels": [lbl]}
            else:
                if lbl not in entries[ja4]["labels"]:
                    entries[ja4]["labels"].append(lbl)
                if prio.get(cat, 9) < prio.get(entries[ja4]["category"], 9):
                    entries[ja4]["category"] = cat

    lines = [
        "# Reglas Suricata 8 generadas automáticamente desde fingerprints/ja4db.csv",
        "# NO editar manualmente: regenerar con `make rules`.",
        "",
    ]

    sid = 9000001
    malware_count = 0
    anomalous_count = 0

    for ja4, info in sorted(entries.items()):
        cat = info["category"]
        labels = "+".join(info["labels"])
        if cat == "malware":
            lines.append(
                f'alert tls any any -> any any ('
                f'msg:"IBERTEX JA4 Malware [{labels}] ({ja4})"; '
                f'flow:to_server; ja4.hash; content:"{ja4}"; bsize:36; '
                f'classtype:trojan-activity; sid:{sid}; rev:1;)'
            )
            sid += 1
            malware_count += 1
        elif cat == "anomalous_sim":
            lines.append(
                f'alert tls any any -> any any ('
                f'msg:"IBERTEX JA4 Perfil Anomalo [{labels}] ({ja4})"; '
                f'flow:to_server; ja4.hash; content:"{ja4}"; bsize:36; '
                f'classtype:policy-violation; sid:{sid}; rev:1;)'
            )
            sid += 1
            anomalous_count += 1

    # Regla informativa para detectar clientes QUIC / HTTP3 sobre UDP/443 (huellas q*)
    lines.extend([
        "",
        "# Observabilidad QUIC / HTTP3 sobre UDP/443 (JA4 comienza por 'q')",
        'alert quic any any -> any any (msg:"IBERTEX QUIC/HTTP3 Cliente Detectado (JA4 q*)"; '
        'flow:to_server; ja4.hash; content:"q"; depth:1; sid:9000501; rev:1;)',
        "",
    ])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"[gen_suricata_rules] Generadas {malware_count} reglas malware, {anomalous_count} anómalas y 1 regla QUIC -> {args.out}")


if __name__ == "__main__":
    main()
