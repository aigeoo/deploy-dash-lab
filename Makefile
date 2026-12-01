COMPOSE := docker compose

.PHONY: lab-up lab-down lab-reset verify verify-hardened evidence evidence-after

## Bring the lab up (builds images on first run).
lab-up:
	$(COMPOSE) up -d --build
	scripts/wait-healthy.sh

## Tear the lab down and remove all state (volumes included).
lab-down:
	$(COMPOSE) down -v

## Reset to a fresh vulnerable build.
lab-reset:
	$(COMPOSE) down -v
	$(COMPOSE) up -d --build
	scripts/wait-healthy.sh

## Run the benign replay, then every PoC, and assert vulnerable-build outcomes.
verify:
	python3 tests/verify.py --profile vulnerable

## Run after hardening: asserts every PoC is blocked and benign flow still works.
verify-hardened:
	python3 tests/verify.py --profile hardened

## Capture evidence for the vulnerable build into evidence/before/.
evidence:
	scripts/capture_evidence.sh before

## Capture evidence after hardening into evidence/after/.
evidence-after:
	scripts/capture_evidence.sh after
