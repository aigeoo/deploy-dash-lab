COMPOSE := docker compose
COMPOSE_HARDENED := docker compose -f docker-compose.yml -f docker-compose.hardened.yml

.PHONY: lab-up lab-up-hardened lab-down lab-reset lab-reset-hardened verify verify-hardened detect evidence evidence-after demo

## Bring the vulnerable lab up (builds images on first run).
lab-up:
	$(COMPOSE) up -d --build
	scripts/wait-healthy.sh

## Bring the hardened lab up (HARDENED=1 + infrastructure overrides).
lab-up-hardened:
	$(COMPOSE_HARDENED) up -d --build
	scripts/wait-healthy.sh

## Tear the lab down and remove all state (volumes included).
lab-down:
	docker compose down -v

## Reset to a fresh vulnerable build.
lab-reset:
	docker compose down -v
	$(MAKE) lab-up

## Reset to a fresh hardened build.
lab-reset-hardened:
	docker compose down -v
	$(MAKE) lab-up-hardened

## Run the benign replay, then every PoC, and assert vulnerable-build outcomes.
verify:
	python3 tests/verify.py --profile vulnerable

## Run after hardening: asserts every PoC is blocked and benign flow still works.
verify-hardened:
	python3 tests/verify.py --profile hardened

## Run detection rules against the current lab state.
detect:
	python3 scripts/detect.py

## Capture evidence for the current lab state into evidence/<label>/.
evidence:
	scripts/capture_evidence.sh before

evidence-after:
	scripts/capture_evidence.sh after

## Before/after scoreboard: vulnerable build vs hardened build, one table.
demo:
	scripts/demo.sh
