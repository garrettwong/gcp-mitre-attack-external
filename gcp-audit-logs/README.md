# GCP Audit Logs

This consists of GCP Audit Logs referenced in the MITRE ATT&CK presentation.

A repository of sample GCP logs for reference, including:

* Organizational Policy Violation for Service Account Key Creation
* Organizational Policy Violation for Service Account Creation
* SSH Key Instance Metadata Changes
* SSH Key Project Metadata Changes
* Data Access for GCS Bucket List
* Data Access for GCS Object Get
* VPC Service Control Violation 
* Security Command Center Bad IP
* Security Command Center Bad Domain
* Security Command Center Leaked Credentials
* Security Command Center Self Account Investigation
* Security Command Center Crypto Mining Detection
* Security Command Center Outgoing DDOS
* OS Logging Agent Log from Syslog

## Sanitization

All samples are sanitized. Organization, project, folder, access-policy and
SCC-source numbers, project IDs, resource and service-account IDs, key
identifiers, VPC-SC tokens, names and external links are replaced with
placeholders such as `[ORG_ID]` or `[PROJECT_ID_2]`. Public IP addresses are
replaced with RFC 5737 documentation addresses (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`). Private RFC 1918 addresses are kept.
The same original value always maps to the same placeholder, so the samples
stay internally consistent.

Before adding a new sample, run:

```bash
python3 scripts/sanitize_audit_logs.py          # rewrite gcp-audit-logs/*.log in place
python3 scripts/sanitize_audit_logs.py --check  # CI runs this and fails on any leak
```
