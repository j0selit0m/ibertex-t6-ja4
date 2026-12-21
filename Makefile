# Makefile · T6 Análisis de tráfico cifrado con JA4+ (Ibertex Logística)
# Incluye: Nivel Mínimo (extracciones tshark/FoxIO y ja4db.csv) + Ampliación (Zeek, Suricata 8, QUIC, ECH, replay y métricas)

SHELL := /bin/bash
COMPOSE := docker compose

.PHONY: help pki rules up down restart status logs check-net trim-pcaps legit extract ech-quic replay eval excelencia clean

help:
	@echo "=================================================================="
	@echo " T6 · Análisis de tráfico cifrado con JA4+ (Ibertex Logística)"
	@echo "=================================================================="
	@echo "Comandos disponibles (Nivel Mínimo + Ampliación):"
	@echo "  make up         - Genera PKI, reglas Suricata, construye y levanta el lab"
	@echo "  make status     - Muestra estado de contenedores e interfaz SPAN"
	@echo "  make check-net  - Verifica conectividad, PAT, Caddy H3, ECH y sensores"
	@echo "  make trim-pcaps - Recorta pcaps/malware_og/ a solo handshakes TLS en pcaps/malware/"
	@echo "  make legit      - Genera tráfico cifrado legítimo + C2 sim en pcaps/legit/"
	@echo "  make extract    - Extrae JA4/JA4+/JA3, cura ja4db.csv y genera summary_report.md"
	@echo "  make rules      - Regenera reglas Suricata 8 desde fingerprints/ja4db.csv"
	@echo "  make ech-quic   - Captura HTTP/3 QUIC, ECH real y prueba de evasión"
	@echo "  make replay     - Reinyecta de forma segura los PCAPs de malware sobre span0"
	@echo "  make eval       - Ejecuta benchmark completo Zeek vs Suricata (métricas TPR/FPR/latencia)"
	@echo "  make excelencia - Evalúa el agente LLM conectado al servidor MCP de tshark"
	@echo "  make logs       - Muestra logs recientes de los contenedores"
	@echo "  make down       - Detiene y elimina contenedores y redes"
	@echo "  make clean      - Limpia PCAPs generados y salidas temporales"

pki:
	@bash lab/pki/gen_certs.sh

rules:
	@python3 scripts/gen_suricata_rules.py --db fingerprints/ja4db.csv --out lab/sensors/suricata/rules/ibertex-ja4.rules

up: pki rules
	@mkdir -p pcaps/legit pcaps/malware pcaps/ech_quic pcaps/replay output/zeek output/suricata
	$(COMPOSE) up -d --build
	@echo ""
	@echo "[OK] Laboratorio Ibertex (Nivel Mínimo + Ampliación) levantado."
	@echo "Siguiente paso: make check-net && make eval"

down:
	$(COMPOSE) down --remove-orphans

restart: down up

status:
	$(COMPOSE) ps
	@echo ""
	@echo "--- Interfaz SPAN en fw-ibertex ---"
	@$(COMPOSE) exec fw-ibertex ip -brief link show span0 || true

logs:
	$(COMPOSE) logs --tail=50

check-net:
	@bash scripts/check_network.sh

trim-pcaps:
	@python3 scripts/trim_malware_pcaps.py --src-dir pcaps/malware_og --dst-dir pcaps/malware

legit:
	@bash scripts/generate_legit.sh

extract:
	@python3 scripts/extract_ja4.py --legit-dir pcaps/legit --malware-dir pcaps/malware --db fingerprints/ja4db.csv --out output --lookup-foxio

ech-quic:
	@bash scripts/generate_ech_quic.sh

replay:
	@bash scripts/replay_malware.sh

eval:
	@python3 scripts/benchmark_sensors.py

excelencia:
	@python3 scripts/eval_excelencia.py --models ollama:qwen2.5:3b

clean:
	@$(COMPOSE) stop zeek-sensor suricata-sensor >/dev/null 2>&1 || true
	@rm -rf pcaps/legit/*.pcap pcaps/ech_quic/*.pcap pcaps/replay/*.pcap output/zeek/* output/suricata/*
	@echo "[OK] Capturas y logs temporales eliminados (ejecuta 'make up' si necesitas levantar de nuevo los sensores)."
