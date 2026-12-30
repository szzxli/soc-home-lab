DOCKER_COMPOSE ?= docker-compose

.PHONY: all capture zeek evaluate test clean

all: capture zeek evaluate

capture:
	mkdir -p data/zeek_logs
	rm -f data/capture.pcap data/ground_truth.json
	$(DOCKER_COMPOSE) build pcap-capture
	$(DOCKER_COMPOSE) up -d victim-web pcap-capture
	sleep 2
	$(DOCKER_COMPOSE) up -d benign-1 benign-2 benign-3 benign-4
	$(DOCKER_COMPOSE) up --exit-code-from attacker attacker
	sleep 2
	$(DOCKER_COMPOSE) down --remove-orphans

zeek:
	mkdir -p data/zeek_logs
	rm -f data/zeek_logs/*.log
	$(DOCKER_COMPOSE) --profile zeek run --rm zeek

evaluate:
	python3 scripts/evaluate_detectors.py

test:
	python3 -m pytest -q tests

clean:
	$(DOCKER_COMPOSE) down --remove-orphans
