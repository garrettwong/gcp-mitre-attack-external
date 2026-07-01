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
| `1a.attack.sh` | Credential Access | Service Account Keys | T1552.005 |
| `1b._secure.sh` | Defense Evasion | Impair Defenses (Org Policy) | T1562.001 |
| `discovery.sh` | Discovery | Cloud Service Discovery | T1613 |
| `persistence.sh` | Persistence | Create Cloud Instance | T1578 |
| `privilege-escalation.sh` | Privilege Escalation | Valid Accounts | T1078.004 |

## Future Improvements
- **Simulations:** Automated attack scripts to verify detection gaps.
- **Tests:** Validation scripts to ensure security policies are effectively blocking attacks.
- **Scorecard:** A visual dashboard (using the MITRE Navigator format) to show progress from 27% to 100% coverage.

## Static Assets
- `static/mitre/enterprise-attack.json`: Full Enterprise MITRE ATT&CK STIX data.
- `static/mitre/iaas-techniques.json`: Filtered list of IaaS and GCP specific techniques.
- `static/enterprise-iaas-matrix.png`: Visual matrix of the Cloud IaaS domain.
