#!/usr/bin/env python3
"""Ajusta /etc/suricata/suricata.yaml de Suricata 8.0 y lo guarda en /opt/ibertex-suricata/suricata.yaml."""
from pathlib import Path
import yaml

SRC_PATH = Path("/etc/suricata/suricata.yaml")
OUT_PATH = Path("/opt/ibertex-suricata/suricata.yaml")

with SRC_PATH.open("r", encoding="utf-8") as fh:
    cfg = yaml.safe_load(fh)

# Interfaz SPAN sin validación de checksum (paquetes tc mirred / tcpreplay)
cfg["af-packet"] = [
    {
        "interface": "span0",
        "cluster-id": 99,
        "cluster-type": "cluster_flow",
        "defrag": True,
        "checksum-checks": "no",
    }
]

cfg["stream"] = cfg.get("stream", {})
cfg["stream"]["checksum-validation"] = False

# Reglas locales Ibertex
cfg["default-rule-path"] = "/etc/suricata/rules"
cfg["rule-files"] = ["ibertex-ja4.rules"]

# Habilitar JA4 y JA3 en TLS + QUIC
app = cfg.setdefault("app-layer", {}).setdefault("protocols", {})
tls = app.setdefault("tls", {})
tls["enabled"] = "yes"
tls["ja3-fingerprints"] = "yes"
tls["ja4-fingerprints"] = "yes"

quic = app.setdefault("quic", {})
quic["enabled"] = "yes"

# Configurar eve-log en /var/log/suricata/eve.json
outputs = cfg.setdefault("outputs", [])
for out_item in outputs:
    if isinstance(out_item, dict) and "eve-log" in out_item:
        eve = out_item["eve-log"]
        eve["enabled"] = True
        eve["filetype"] = "regular"
        eve["filename"] = "eve.json"
        eve["types"] = [
            {"alert": {"tagged-packets": True}},
            {"tls": {"extended": True}},
            {"quic": None},
            {"flow": None},
            {"stats": {"totals": True, "threads": False, "deltas": False}},
        ]

OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
with OUT_PATH.open("w", encoding="utf-8") as fh:
    fh.write("%YAML 1.1\n---\n")
    yaml.safe_dump(cfg, fh, sort_keys=False)

print(f"[configure_suricata] {OUT_PATH} generado con span0, JA4 y QUIC.")
