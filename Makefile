# Every target that verifies something starts the lab from a clean state, so
# results never depend on what ran before.
PY := python3

.PHONY: help secrets lab-up lab-up-hardened lab-down smoke benign verify \
        verify-hardened verify-isolation verify-all detect metrics audit evidence demo lint

help:  ## List targets.
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

secrets:  ## Generate the git-ignored .env with random secrets (idempotent).
	$(PY) -m labkit.lab secrets

lab-up:  ## Start the vulnerable build from a clean state.
	$(PY) -m labkit.lab up none

lab-up-hardened:  ## Start the hardened build (all fixes) from a clean state.
	$(PY) -m labkit.lab up all

lab-down:  ## Stop the lab and delete its volumes.
	$(PY) -m labkit.lab down

smoke:  ## Check the running lab answers (any profile).
	$(PY) -m tests.smoke

benign:  ## Replay the legitimate workflows against the running lab.
	$(PY) -m benign.replay

verify:  ## Vulnerable build: benign green, every PoC succeeds.
	$(PY) -m tests.verify vulnerable

verify-hardened:  ## Hardened build: benign green, every PoC blocked.
	$(PY) -m tests.verify hardened

verify-isolation:  ## One fix at a time: each PoC blocked by its own fix.
	$(PY) -m tests.verify isolation

verify-all: verify verify-hardened verify-isolation  ## All three profiles.

detect:  ## Evaluate detection rules D-1..D-4 on the running lab.
	$(PY) -m scripts.detect

metrics:  ## Measure detection precision/recall (detection-only lab).
	$(PY) -m scripts.detection_metrics

audit:  ## Print the running lab's audit log as JSON lines.
	$(PY) -m labkit.lab audit

evidence:  ## Regenerate evidence/ from clean runs (~8 min).
	$(PY) -m scripts.capture_evidence

demo:  ## Before/after scoreboard from fresh runs (~5 min).
	$(PY) -m scripts.demo

lint:  ## Byte-compile all Python and shellcheck the PoCs if available.
	$(PY) -m compileall -q lab labkit benign tests scripts poc
	@command -v shellcheck >/dev/null && shellcheck poc/*.sh scripts/*.sh || echo "shellcheck not installed; skipped"
