# 🛡️ GCP MITRE ATT&CK Framework Implementation

[![GCP](https://img.shields.io/badge/Google%20Cloud-Platform-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-FF6600)](https://attack.mitre.org/matrices/enterprise/cloud/iaas/)
[![tests](https://github.com/garrettwong/gcp-mitre-attack-external/actions/workflows/tests.yml/badge.svg)](https://github.com/garrettwong/gcp-mitre-attack-external/actions/workflows/tests.yml)
[![ATT&CK IaaS coverage](https://img.shields.io/badge/ATT%26CK%20IaaS%20coverage-104%2F104-34a853)](static/mitre/coverage-matrix.md)

This repository provides a comprehensive framework for simulating, detecting, and preventing MITRE ATT&CK techniques within Google Cloud Platform (GCP). It was originally inspired by the fwd:cloudsec talk ["OH CR&P! I think we've been breached"](https://fwdcloudsec.org/speakers.html#oh-crp).

## 🎯 Core Objectives

1.  **Demonstrate Coverage:** Map all 104 active MITRE ATT&CK (v19.1) IaaS techniques to GCP-native controls: Organization Policies (prevention), Security Command Center (detection) and Cloud Audit Logs (telemetry). See the [coverage matrix](static/mitre/coverage-matrix.md).
2.  **Comparative Analysis:** Contrast "Default/Vulnerable" configurations against "Hardened/Secure" best practices.
3.  **Active Simulation:** Provide executable bash scripts that simulate TTPs to verify telemetry and detection.
4.  **Visual Reporting:** Automatically generate a visual dashboard of security posture and simulation results.

---

## 🏗️ Architecture & Workflow

The framework operates on a **Simulate -> Capture -> Visualize** cycle.

```mermaid
graph TD
    subgraph "Execution Phase"
        A[orchestrate.sh] --> B[Default Scenarios]
        A --> C[Secure Scenarios]
        A --> D[Mapping Tests]
    end

    subgraph "Simulation Engine"
        B & C & D --> E{common.sh}
        E -- "Real Mode" --> F[Google Cloud APIs]
        E -- "Mock Mode" --> G[Simulated Audit Logs]
    end

    subgraph "Analysis & Visualization"
        F & G --> H[logs/audit_logs.json]
        H --> I[visualize.py]
        I --> J[visual_results.svg]
    end
```

---

## 📂 Project Structure

*   `scripts/`: Core simulation logic and demo scenarios.
    *   `common.sh`: shared library (`run_gcloud`, `run_gsutil`, `run_cmd`, `sim_sleep`, `query_scc_findings`, `expect_blocked` / `expect_allowed`).
    *   `gcp_simulator.py`: stateful offline model of gcloud/gsutil used in simulation mode (enforces org policies and VPC-SC, emits Cloud Audit Log events).
    *   `mitre_coverage.py`: validates the coverage manifest and generates the matrix, ATT&CK Navigator layer and detections.
    *   `mappings/`: one active simulation per ATT&CK IaaS technique (104), plus `deprecated/` for revoked techniques.
    *   `1a…4b`: default-vs-secure demo scenarios that assert which attack steps each control blocks.
    *   `create_detections.sh`: generated; creates one log-based metric per technique.
*   `static/mitre/`
    *   `gcp-coverage-manifest.json`: **source of truth** mapping each technique to prevention / detection / telemetry and its simulation.
    *   `coverage-matrix.md`, `gcp-aggregate-layer.json` (ATT&CK Navigator), `gcp-detections.json`: generated with `make artifacts`.
*   `gcp-audit-logs/`: Sample audit logs for reference and training.
*   `tests/`: pytest suite (570+ tests) run by CI on every commit.

---

## 🧪 Tests & CI

**Prerequisite: sensitive-data scan.** [`sensitive-data-scan.yml`](.github/workflows/sensitive-data-scan.yml)
runs before lint and tests. It runs `scripts/scan_sensitive_data.py`, which finds secrets and real GCP
project IDs, project numbers, organization IDs, folder IDs and service-account emails. It also runs
gitleaks and checks that the sample audit logs are sanitized. Exceptions for demo or test data go in
[`.github/sensitive-data-allowlist.json`](.github/sensitive-data-allowlist.json) (or an inline
`sensitive-scan: allow` comment) and in [`.gitleaks.toml`](.gitleaks.toml). Run it locally with `make scan`.

```bash
python -m pip install -r requirements-dev.txt
make test       # full suite with a 95% coverage gate (currently ~98.6%)
make lint       # bash -n + shellcheck on every script
```

The suite runs **every** technique simulation offline and checks that it
emits the Cloud Audit Log methods its detection relies on. It also checks the
default-vs-secure scenarios control by control, validates the manifest against
the official ATT&CK data and the real GCP constraint and SCC category
catalogs, and runs `orchestrate.sh` end to end. A test that is skipped or
marked xfail fails the run. [`.github/workflows/tests.yml`](.github/workflows/tests.yml)
runs everything on every push and pull request.

---

## 🚀 Getting Started

### Prerequisites
*   Google Cloud SDK (`gcloud`): real mode only
*   Two GCP Projects (recommended: `mitre-default` and `mitre-secure`): real mode only
*   Python 3.9+ (simulator, coverage tooling, dashboard)

### 1. Configuration
Create a `config.env` in the root directory:
```bash
export PROJECT_DEFAULT="your-vulnerable-project-id"
export PROJECT_SECURE="your-hardened-project-id"
export ORG_ID="your-organization-id"
```

### 2. Run Simulations
You can run the full suite in **Simulation Mode** (no GCP resources required):
```bash
export FORCE_SIMULATE=true
./orchestrate.sh
```

### 3. Generate Dashboard
```bash
python3 visualize.py
```
Open `visual_results.svg` to view your security scorecard.

### 4. Coverage tooling
```bash
python3 scripts/mitre_coverage.py validate            # manifest checks
python3 scripts/mitre_coverage.py report              # Markdown matrix
python3 scripts/mitre_coverage.py navigator -o layer.json   # load in ATT&CK Navigator
PROJECT_ID=my-proj ./scripts/create_detections.sh      # deploy log-based detections
```

---

## 📘 Detailed Guides

*   [**Setup Guide**](GUIDE_SETUP.md): Detailed project and IAM configuration.
*   [**Simulation Guide**](GUIDE_SIMULATION.md): How the simulator works and how to add new TTP simulations.
*   [**Coverage Matrix**](static/mitre/coverage-matrix.md): Every technique with its GCP controls (generated).
*   [**Coverage Context**](static/mitre/coverage-summary.md): The 27% → 100% coverage narrative.
