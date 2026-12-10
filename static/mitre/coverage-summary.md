# How coverage is counted

The [coverage matrix](coverage-matrix.md) is generated from
[`gcp-coverage-manifest.json`](gcp-coverage-manifest.json) and has the current numbers. This page
explains what they mean.

## Detection

A technique counts as **detected** only if something alerts on it:

* a built-in Security Command Center finding category mapped in the manifest, or
* a custom detection in the manifest: a single-event log match or a threshold per principal or IP
  address. These exist for techniques with no built-in detector.

Every technique also lists the Cloud Audit Log methods it produces. Those become **hunting** rules
(Sigma, YARA-L, Splunk and optional Cloud Monitoring policies). They match routine administration
as well as attacks, so they **don't count as detection**.

`mitre_coverage.py validate` fails if any technique has no SCC or custom detection.

## Prevention

Each technique's preventive controls fall into one of three groups:

* **Enforceable:** an Organization Policy constraint, VPC Service Controls, Binary Authorization,
  Cloud Armor or a hierarchical firewall policy, which the Terraform baseline or the secure
  scenarios can apply.
* **Guidance only:** IAM least privilege or configuration practice. Worth doing, but nothing here
  enforces it.
* **None known:** some techniques, mostly discovery, can't be prevented without breaking normal
  use. Listing a control that doesn't stop the technique would overstate coverage, so the manifest
  leaves them empty.

## Validation

The test suite runs every simulation against the offline simulator and checks that each detection
fires on the simulated logs. That proves the scripts, the simulator model and the manifest are
consistent, not that Google Cloud behaves as modelled. Techniques confirmed against a real project
are recorded in [`live-validation.json`](live-validation.json) and shown in the matrix.

Telemetry that no CLI command can produce, such as Workspace sign-in failures, is marked
`"reproducible": false` in the manifest. Detections over it are tested against sample log entries
instead.

## Scenario scripts

The default-vs-secure scenarios in `scripts/` predate the per-technique simulations:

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

The `*b.attack.sh` scripts assert with `expect_blocked` that the hardened project blocks each
attack step.

## Static assets

* `enterprise-attack.json`: full Enterprise ATT&CK STIX data.
* `iaas-techniques.json` / `iaas-techniques-array.json`: the IaaS subset (the tooling reads the array form).
* `cis-gcp-mapping.json`: CIS Google Cloud Foundation Benchmark to ATT&CK mapping (reference only;
  not used by the tooling).
* `../enterprise-iaas-matrix.png`: the IaaS matrix.
