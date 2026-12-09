# MITRE ATT&CK Coverage Context for GCP

This document provides a summary of the MITRE ATT&CK coverage goal: **100% Coverage vs. 27% (Default).**

## The "27% Coverage" Problem
In many default cloud configurations, including GCP, only about **27%** of the MITRE ATT&CK matrix is effectively covered by native, out-of-the-box detections and logs without specific security enhancements or configuration.

- **Blind Spots:** Initial Access via unmanaged service account keys, Lateral Movement through default IAM permissions, and Discovery via broad asset inventory permissions.
- **Default State:** Represented by the `*a_default.sh` scripts in the `scripts/` directory.

## The "100% Coverage" Goal
The objective is to reach full coverage (Prevention and Detection) by:
1. **Hardening Policies:** Using Organization Policies to disable insecure defaults (e.g., `iam.disableServiceAccountKeyCreation`).
2. **Enhanced Logging:** Enabling Cloud Audit Logs (Admin Activity, Data Access) and Security Command Center (SCC) detections.
3. **Detection Engineering:** Creating custom alerts for specific TTPs that are not covered by default SCC findings.

## Mapping of Existing Scripts to MITRE TTPs

| Script | Tactic | Technique | MITRE ID |
|--------|--------|-----------|----------|
| `1a.attack.sh` | Initial Access | Valid Accounts: Cloud Accounts (leaked key) | T1078.004 |
| `1b.attack.sh` | Persistence | Additional Cloud Credentials (blocked by Org Policy) | T1098.001 |
| `2a.attack.sh` | Persistence | SSH Authorized Keys | T1098.004 |
| `3a.attack.sh` | Exfiltration | Transfer Data to Cloud Account | T1537 |
| `4a.attack.sh` | Defense Impairment | Create Cloud Instance | T1578.002 |
| `discovery.sh` | Discovery | Cloud Infrastructure Discovery | T1580 |
| `persistence.sh` | Defense Impairment | Create Cloud Instance | T1578.002 |
| `privilege-escalation.sh` | Privilege Escalation | Valid Accounts | T1078.004 |

## Current State: 100% of the IaaS matrix
All 104 active ATT&CK v19.1 IaaS techniques now have:
- an **active simulation** in `scripts/mappings/` that runs against real GCP or offline;
- a **preventive control** and a **detection** (an SCC finding and/or an alertable Cloud Audit Log method) in
  [`gcp-coverage-manifest.json`](gcp-coverage-manifest.json);
- a **test** proving the simulation emits the telemetry its detection depends on.

The scenario scripts (`*b.attack.sh`) assert that the hardened project blocks each attack step with
`expect_blocked`. The [coverage matrix](coverage-matrix.md) and the ATT&CK Navigator layer
([`gcp-aggregate-layer.json`](gcp-aggregate-layer.json)) are generated from the manifest.

## Static Assets
- `static/mitre/enterprise-attack.json`: Full Enterprise MITRE ATT&CK STIX data.
- `static/mitre/iaas-techniques.json` / `iaas-techniques-array.json`: Filtered list of IaaS techniques (the array form is the one the tooling reads).
- `static/mitre/gcp-coverage-manifest.json`: Technique → GCP control mapping (source of truth).
- `static/enterprise-iaas-matrix.png`: Visual matrix of the Cloud IaaS domain.
