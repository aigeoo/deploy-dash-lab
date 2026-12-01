COMPOSE := docker compose

.PHONY: lab-up lab-down lab-reset verify verify-hardened evidence evidence-after

lab-up:
	$(COMPOSE) up -d --build
	scripts/wait-healthy.sh

lab-down:
	$(COMPOSE) down -v

lab-reset:
	$(COMPOSE) down -v
	$(COMPOSE) up -d --build
	scripts/wait-healthy.sh

verify:
	python3 tests/verify.py --profile vulnerable

verify-hardened:
	python3 tests/verify.py --profile hardened

evidence:
	scripts/capture_evidence.sh before

evidence-after:
	scripts/capture_evidence.sh after
