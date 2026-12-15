# Makefile · T6 Análisis de tráfico cifrado con JA4+ (Ibertex Logística)
# Fase actual: Infraestructura base + Nivel Mínimo (extracciones tshark/FoxIO y base de huellas)

SHELL := /bin/bash
COMPOSE := docker compose

.PHONY: help pki up down restart status logs check-net legit extract clean-pcaps

help:
	@echo "=================================================================="
	@echo " T6 · Análisis de tráfico cifrado con JA4+ (Ibertex Logística)"
	@echo "=================================================================="
	@echo "Comandos disponibles (Nivel Mínimo):"
	@echo "  make up         - Genera PKI, construye imágenes y levanta el lab"
	@echo "  make status     - Muestra estado de contenedores e interfaces SPAN"
	@echo "  make check-net  - Verifica conectividad y filtrado iptables P7"
	@echo "  make legit      - Genera tráfico cifrado legítimo + C2 sim y captura PCAPs"
	@echo "  make extract    - Extrae JA4/JA4+/JA3 (legit + malware) y actualiza ja4db.csv"
	@echo "  make logs       - Muestra logs de los contenedores"
	@echo "  make down       - Detiene y elimina contenedores y redes"
	@echo "  make clean      - Limpia PCAPs generados y salidas temporales"

pki:
	@bash lab/pki/gen_certs.sh

up: pki
	@mkdir -p pcaps/legit pcaps/malware pcaps/ech_quic output
	$(COMPOSE) up -d --build
	@echo ""
	@echo "[OK] Laboratorio Ibertex (Nivel Mínimo) levantado."
	@echo "Siguiente paso: make check-net && make legit && make extract"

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

legit:
	@bash scripts/generate_legit.sh

extract:
	@python3 scripts/extract_ja4.py --legit-dir pcaps/legit --malware-dir pcaps/malware --db fingerprints/ja4db.csv --out output --lookup-foxio

clean:
	@rm -rf pcaps/legit/*.pcap output/*
	@echo "[OK] Capturas legítimas y salidas temporales eliminadas."
