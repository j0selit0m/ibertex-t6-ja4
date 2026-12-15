#!/usr/bin/env bash
set -euo pipefail

CSV_PATH="${JA4DB_CSV:-/fingerprints/ja4db.csv}"
TSV_PATH="/tmp/ja4db.tsv"
LOG_DIR="/logs/zeek"

mkdir -p "$LOG_DIR"

echo "[zeek-sensor] Esperando a que la interfaz span0 esté UP en fw-ibertex..."
for _ in $(seq 1 30); do
  if ip link show span0 2>/dev/null | grep -q "UP"; then
    break
  fi
  sleep 1
done

if ! ip link show span0 >/dev/null 2>&1; then
  echo "[zeek-sensor] ERROR: span0 no disponible."
  exit 1
fi

echo "[zeek-sensor] Generando tabla TSV para Zeek Input Framework desde $CSV_PATH..."
python3 - "$CSV_PATH" "$TSV_PATH" <<'PY'
import csv, sys

csv_path, tsv_path = sys.argv[1], sys.argv[2]
prio = {"malware": 0, "anomalous_sim": 1, "malware_shared_stack": 2, "legit": 3, "os_background": 4}
agg = {}
with open(csv_path, "r", encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        ja4 = (row.get("ja4") or "").strip()
        if not ja4:
            continue
        cat = (row.get("category") or "unknown").strip()
        lbl = (row.get("label") or "unknown").strip()
        ja4s = (row.get("ja4s") or "").strip() or "none"
        ja4x = (row.get("ja4x") or "").strip() or "none"
        if ja4 not in agg:
            agg[ja4] = {"labels": [lbl], "category": cat, "ja4s": ja4s, "ja4x": ja4x}
        else:
            if lbl not in agg[ja4]["labels"]:
                agg[ja4]["labels"].append(lbl)
            if prio.get(cat, 9) < prio.get(agg[ja4]["category"], 9):
                agg[ja4]["category"] = cat
            if agg[ja4]["ja4s"] == "none" and ja4s != "none":
                agg[ja4]["ja4s"] = ja4s
            if agg[ja4]["ja4x"] == "none" and ja4x != "none":
                agg[ja4]["ja4x"] = ja4x

with open(tsv_path, "w", encoding="utf-8", newline="\n") as out:
    out.write("#separator \\x09\n")
    out.write("#fields\tja4\tlabel\tcategory\tja4s\tja4x\n")
    for ja4, info in sorted(agg.items()):
        labels_str = "+".join(info["labels"])
        out.write(f"{ja4}\t{labels_str}\t{info['category']}\t{info['ja4s']}\t{info['ja4x']}\n")
print(f"[zeek-sensor] Cargadas {len(agg)} huellas únicas en {tsv_path}")
PY

cd "$LOG_DIR"
echo "[zeek-sensor] Iniciando Zeek 7.2 + FoxIO JA4 sobre span0 (logs en $LOG_DIR)..."
exec zeek -C -i span0 /usr/local/zeek/share/zeek/site/local.zeek
