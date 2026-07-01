# 🎭 Simulation & Mocking Guide

This project features a robust **Simulation Mode** that allows you to test the framework logic, validation tests, and dashboard generation without requiring an active Google Cloud environment or incurring costs.

## How it Works

The simulation engine is implemented in `scripts/common.sh`. It wraps standard Google Cloud CLI tools (`gcloud`, `gsutil`) and intercepts calls when `SIMULATE_GCP=true`.

### Intercepted Commands
When in simulation mode:
1.  **Commands are NOT executed** against GCP.
2.  **Mock Logs** are generated and appended to `logs/audit_logs.json`.
3.  **Exit Codes** are always `0` (Success) unless explicitly mocked otherwise.

## Enabling Simulation Mode

You can enable simulation mode in two ways:

1.  **Environment Variable:**
    ```bash
    export FORCE_SIMULATE=true
    ./orchestrate.sh
    ```

2.  **Explicit Flag in common.sh:**
    The scripts check for the presence of certain environment variables to determine if they should run in mock mode.

## Customizing Mock Logs

The `generate_mock_audit_log` function in `scripts/common.sh` maps specific command patterns to realistic Cloud Audit Log method names:

```bash
if [[ "$cmd" == *"instances create"* ]]; then method="v1.compute.instances.insert"; fi
if [[ "$cmd" == *"iam service-accounts keys create"* ]]; then method="google.iam.admin.v1.CreateServiceAccountKey"; fi
```

To add more realism, you can extend this logic to include more service-specific methods.

## Testing Your Changes
You should always run the test suite in simulation mode after adding new mapping scripts:

```bash
export SIMULATE_GCP=true
python3 -m unittest tests/test_mitre_mapping.py
```
