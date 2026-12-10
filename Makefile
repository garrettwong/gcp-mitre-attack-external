PYTHON ?= python3
SHELL_SCRIPTS := $(shell git ls-files '*.sh' 2>/dev/null || find . -name '*.sh' -not -path './.git/*')

.PHONY: help scan scan-history install-hooks test lint validate verify-telemetry artifacts terraform-test simulate dashboard clean

help:
	@echo "make scan              secrets / real GCP identifier scan (CI prerequisite)"
	@echo "make scan-history      the same over every file version on every ref, plus gitleaks"
	@echo "make install-hooks     run scripts/secret-scan.sh on every commit (pre-commit hook)"
	@echo "make test              run the full test suite with coverage (what CI runs)"
	@echo "make lint              bash -n + shellcheck (errors) on every shell script"
	@echo "make validate          validate the ATT&CK coverage manifest"
	@echo "make verify-telemetry  run every simulation; check its telemetry and that its detection fires"
	@echo "make artifacts         regenerate the coverage matrix, Navigator layer and detections"
	@echo "                       (alert policies, Sigma, YARA-L, Splunk under static/mitre/detections/,"
	@echo "                       Terraform data under terraform/baseline/)"
	@echo "make terraform-test    terraform fmt/validate/test (mocked provider) for every module"
	@echo "make simulate          run orchestrate.sh in simulation mode"
	@echo "make dashboard         render visual_results.svg / summary.json from logs/"

scan:
	$(PYTHON) scripts/scan_sensitive_data.py
	$(PYTHON) scripts/sanitize_audit_logs.py --check

scan-history:
	scripts/secret-scan.sh --history

install-hooks:
	git config core.hooksPath scripts/git-hooks
	@echo "pre-commit hook installed: scripts/secret-scan.sh runs on every commit"

test:
	$(PYTHON) -m pytest

lint:
	@for f in $(SHELL_SCRIPTS); do bash -n "$$f" || exit 1; done
	@shellcheck -S error -x $(SHELL_SCRIPTS)
	@echo "lint: $(words $(SHELL_SCRIPTS)) shell scripts passed bash -n and shellcheck"

validate:
	$(PYTHON) scripts/mitre_coverage.py validate

verify-telemetry:
	$(PYTHON) scripts/mitre_coverage.py verify-telemetry

artifacts:
	$(PYTHON) scripts/mitre_coverage.py report -o static/mitre/coverage-matrix.md
	$(PYTHON) scripts/mitre_coverage.py navigator -o static/mitre/gcp-aggregate-layer.json
	$(PYTHON) scripts/mitre_coverage.py detections -o static/mitre/gcp-detections.json
	$(PYTHON) scripts/mitre_coverage.py detections --format gcloud -o scripts/create_detections.sh
	chmod +x scripts/create_detections.sh
	$(PYTHON) scripts/mitre_coverage.py export-detections -o static/mitre/detections
	$(PYTHON) scripts/mitre_coverage.py terraform -o terraform/baseline

TERRAFORM_DIRS := $(sort $(dir $(wildcard terraform/modules/*/main.tf terraform/examples/*/main.tf)))

terraform-test:
	terraform fmt -recursive -check terraform
	@for d in $(TERRAFORM_DIRS); do \
		echo "== $$d"; \
		terraform -chdir=$$d init -backend=false -input=false >/dev/null && \
		terraform -chdir=$$d validate && \
		terraform -chdir=$$d test || exit 1; \
	done

simulate:
	FORCE_SIMULATE=true ./orchestrate.sh

dashboard:
	$(PYTHON) visualize.py

clean:
	rm -rf logs .pytest_cache htmlcov .coverage coverage.xml
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
