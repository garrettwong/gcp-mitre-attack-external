# 🛡️ GCP MITRE ATT&CK Framework Implementation

[![GCP](https://img.shields.io/badge/Google%20Cloud-Platform-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-FF6600)](https://attack.mitre.org/matrices/enterprise/cloud/iaas/)
[![tests](https://github.com/garrettwong/gcp-mitre-attack-external/actions/workflows/tests.yml/badge.svg)](https://github.com/garrettwong/gcp-mitre-attack-external/actions/workflows/tests.yml)
[![ATT&CK IaaS coverage](https://img.shields.io/badge/ATT%26CK%20IaaS%20coverage-104%2F104-34a853)](static/mitre/coverage-matrix.md)
[![Detections](https://img.shields.io/badge/detections-80%20SCC%20%2B%2024%20custom-4285f4)](static/mitre/coverage-matrix.md)

This repository provides a comprehensive framework for simulating, detecting, and preventing MITRE ATT&CK techniques within Google Cloud Platform (GCP). It was originally inspired by the fwd:cloudsec talk ["OH CR&P! I think we've been breached"](https://fwdcloudsec.org/speakers.html#oh-crp).

## 🎯 Core Objectives

1.  **Demonstrate Coverage:** Map all 104 active MITRE ATT&CK (v19.1) IaaS techniques to GCP-native controls: Organization Policies (prevention), Security Command Center plus custom log-based detections where SCC has no detector (detection), and Cloud Audit Logs (telemetry). See the [coverage matrix](static/mitre/coverage-matrix.md).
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
    *   `deploy_alert_policies.sh`: creates or updates one Cloud Monitoring alert policy per technique.
    *   `logging_filter.py`: parses, evaluates and translates the Cloud Logging filters the detections are written in.
*   `static/mitre/`
    *   `gcp-coverage-manifest.json`: **source of truth** mapping each technique to prevention / detection / telemetry and its simulation.
    *   `coverage-matrix.md`, `gcp-aggregate-layer.json` (ATT&CK Navigator), `gcp-detections.json`: generated with `make artifacts`.
    *   `detections/`: generated detection exports (Cloud Monitoring alert policies, Sigma, YARA-L 2.0, Splunk). See [Detections & alerting](#-detections--alerting).
*   `terraform/`: the secure baseline as code (org policies, Data Access audit logs, VPC Service Controls, detections), generated from the manifest. See [Terraform](#-terraform-secure-baseline).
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
make terraform-test  # terraform fmt / validate / test (mocked provider)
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
python3 scripts/mitre_coverage.py export-detections   # alert policies, Sigma, YARA-L, Splunk
PROJECT_ID=my-proj ./scripts/create_detections.sh      # deploy log-based metrics
PROJECT_ID=my-proj ./scripts/deploy_alert_policies.sh  # deploy alert policies
```

---

## 🚨 Detections & alerting

Every technique has a detection written as a Cloud Logging filter over the audit telemetry
in the manifest. The 24 techniques with no built-in Security Command Center detector also get
a **custom detection**: a single-event match (for example, a packet mirroring policy created,
a snapshot deleted, a folder moved) or a per-principal threshold (for example, 20 compute
inventory calls in 10 minutes, or 5 MFA codes in 10 minutes). Threshold rules become a labelled
log-based metric plus a PromQL alert policy, a Sigma `event_count` correlation, a YARA-L
`match … over` rule and a Splunk `stats count` search. `make artifacts` exports every detection to
[`static/mitre/detections/`](static/mitre/detections/):

| Directory | Format | Use it with |
|---|---|---|
| `cloud-monitoring/` | Cloud Monitoring `AlertPolicy` JSON (log match or PromQL threshold) | `scripts/deploy_alert_policies.sh` |
| `log-metrics/` | Labelled `LogMetric` JSON for threshold rules | `scripts/deploy_alert_policies.sh` |
| `sigma/` | [Sigma](https://sigmahq.io/) rules (`product: gcp`, `service: gcp.audit`) | any Sigma backend |
| `yara-l/` | YARA-L 2.0 rules over UDM (`GCP_CLOUDAUDIT`) | Google Security Operations |
| `splunk/savedsearches.conf` | Splunk saved searches | Splunk Add-on for Google Cloud Platform |

Severity comes from the technique's most severe tactic: impact, exfiltration and defense
impairment are `CRITICAL`; discovery and collection are `WARNING`; everything else is `ERROR`.

```bash
# Create (or update) the alert policies and route them to your notification channels
PROJECT_ID=my-proj \
NOTIFICATION_CHANNELS=projects/my-proj/notificationChannels/123 \
./scripts/deploy_alert_policies.sh                 # or pass rule names, e.g. mitre_t1098_004
```

The test suite parses every filter and checks that each technique's detections actually
**fire** on the logs its simulation emits. Guest-level rules such as `tcpdump` (T1040) or
`netstat` (T1049) read Ops Agent `auditd` records, which the simulator produces for
`gcloud compute ssh --command`. The load balancer flood rule (T1499.003) is checked against
sample request-log entries. It also checks that the Sigma, YARA-L and
Splunk translations are well-formed. Field mappings for the non-Google back ends live in
`FIELDS` in `scripts/logging_filter.py`; check them against your parser or pipeline.

---

## 🏗️ Terraform secure baseline

[`terraform/`](terraform/README.md) deploys the hardened side of the comparison: every Organization
Policy the manifest relies on, Data Access audit logging (with an optional aggregated sink), a VPC
Service Controls perimeter (dry-run by default), and all 128 detections as Cloud Monitoring alert
policies. The modules read `terraform/baseline/*.json`, which `make artifacts` generates from the
manifest, so adding a technique or detection to the manifest flows through to Terraform without
any HCL changes.

```bash
cd terraform/examples/secure-org && cp terraform.tfvars.example terraform.tfvars
terraform init && terraform plan
make terraform-test   # offline: fmt, validate and `terraform test` with a mocked provider
```

---

## 📘 Detailed Guides

*   [**Setup Guide**](GUIDE_SETUP.md): Detailed project and IAM configuration.
*   [**Simulation Guide**](GUIDE_SIMULATION.md): How the simulator works and how to add new TTP simulations.
*   [**Coverage Matrix**](static/mitre/coverage-matrix.md): Every technique with its GCP controls (generated).
*   [**Terraform**](terraform/README.md): Deploying the secure baseline as code.
*   [**Coverage Context**](static/mitre/coverage-summary.md): The 27% → 100% coverage narrative.
