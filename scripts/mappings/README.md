# MITRE ATT&CK GCP Mapping Scripts

This directory contains automatically generated placeholder mapping scripts for **all 112 MITRE ATT&CK Cloud/IaaS techniques**. 

## Purpose
The purpose of these scripts is to establish a framework for demonstrating **100% MITRE ATT&CK Coverage** in Google Cloud Platform (GCP). Currently, out-of-the-box GCP configurations might only cover ~27% of techniques (mostly through default logging and basic Security Command Center findings).

Each script in this directory provides a template for mapping a specific TTP to its corresponding GCP defensive controls across three categories:

1. **Prevention:** Google Cloud Organization Policies or IAM configuration that prevents the technique (e.g., `constraints/iam.disableServiceAccountKeyCreation`).
2. **Detection:** Security Command Center (SCC) Premium Event Threat Detection (ETD) or Container Threat Detection (CTD) findings.
3. **Telemetry/Hunting:** Cloud Audit Logs (Admin Activity, Data Access) and VPC Flow Logs queries to hunt for the technique.

## Usage
These scripts are designed to be integrated into a larger testing and reporting pipeline. To use them:

```bash
# Example: Running the mapping evaluation for Valid Accounts (T1078.004)
./T1078_004_cloud_accounts.sh
```

## Future Work
- Replace placeholder `[POLICY_NAME]`, `[SCC_CATEGORY]`, and `[API_METHOD]` in each script with actual GCP control values.
- Integrate these bash scripts with a CI/CD pipeline (e.g., Cloud Build) to periodically assert that the hardened `mitre-secure` project maintains 100% coverage via automated tests.
