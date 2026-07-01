# 🛡️ GCP MITRE ATT&CK Framework Implementation

[![GCP](https://img.shields.io/badge/Google%20Cloud-Platform-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-FF6600)](https://attack.mitre.org/matrices/enterprise/cloud/iaas/)

This repository provides a comprehensive framework for simulating, detecting, and preventing MITRE ATT&CK techniques within Google Cloud Platform (GCP). It was originally inspired by the fwd:cloudsec talk ["OH CR&P! I think we've been breached"](https://fwdcloudsec.org/speakers.html#oh-crp).

## 🎯 Core Objectives

1.  **Demonstrate Coverage:** Map all 112+ MITRE ATT&CK Cloud IaaS techniques to GCP-native controls.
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
    *   `scripts/mappings/`: 112+ scripts mapping individual TTPs to GCP controls (Prevention, Detection, Telemetry).
*   `gcp-audit-logs/`: Sample audit logs for reference and training.
*   `static/`: MITRE ATT&CK metadata and visual assets.
*   `tests/`: Unit tests and coverage validation suite.

---

## 🚀 Getting Started

### Prerequisites
*   Google Cloud SDK (`gcloud`)
*   Two GCP Projects (recommended: `mitre-default` and `mitre-secure`)
*   Python 3.x (for visualization)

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

---

## 📘 Detailed Guides

*   [**Setup Guide**](GUIDE_SETUP.md): Detailed project and IAM configuration.
*   [**Simulation Guide**](GUIDE_SIMULATION.md): How to add new TTP simulations.
*   [**Mapping Matrix**](static/mitre/coverage-summary.md): Full breakdown of GCP vs MITRE techniques.

---

## ⚖️ Disclaimer
```
Copyright 2021-2026 Google LLC. This software is provided as-is, without warranty or representation for any use or purpose. Your use of it is subject to your agreement with Google.
```
