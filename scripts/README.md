# scripts

| Path | What it is |
|---|---|
| `common.sh` | Shared library sourced by every script: the `run_gcloud` / `run_gsutil` / `run_cmd` wrappers (real or simulated), `query_scc_findings`, `query_technique_telemetry`, `expect_blocked` / `expect_allowed` |
| `gcp_simulator.py` | Offline model of `gcloud` / `gsutil` used when `SIMULATE_GCP=true` |
| `mitre_coverage.py` | Manifest validation and every generated artifact (`make artifacts`) |
| `logging_filter.py` | Parser, evaluator and SIEM translator for the Cloud Logging filter subset detections use |
| `mappings/` | One simulation per ATT&CK IaaS technique (see its README) |
| `1a`…`4b` | Default-vs-secure scenarios run by `orchestrate.sh` |
| `discovery.sh`, `persistence.sh`, `privilege-escalation.sh` | Older standalone scenarios |
| `create_detections.sh` | Generated: one log-based metric per detection |
| `deploy_alert_policies.sh` | Creates or updates the Cloud Monitoring alert policies |
| `scan_sensitive_data.py`, `sanitize_audit_logs.py` | Secret / identifier scan and sample-log sanitizer used by CI |

Demo presentation notes are in [`docs/presentation-notes.md`](../docs/presentation-notes.md).
