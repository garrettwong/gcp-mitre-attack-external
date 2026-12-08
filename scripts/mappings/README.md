# MITRE ATT&CK GCP Technique Simulations

One executable script per **active** MITRE ATT&CK (v19.1) IaaS technique:
**104 scripts covering all 104 techniques**. Each script:

1. **Prevention:** checks the Organization Policy constraint(s) that block the technique.
2. **Detection:** queries Security Command Center for the finding categories
   mapped to the technique (`query_scc_findings`, sourced from the manifest).
3. **Active simulation:** setup → execution → validation (including the Cloud
   Audit Log query a detection would use) → teardown.

The mapping of each technique to its controls lives in
[`static/mitre/gcp-coverage-manifest.json`](../../static/mitre/gcp-coverage-manifest.json);
the generated matrix is in
[`static/mitre/coverage-matrix.md`](../../static/mitre/coverage-matrix.md).

`deprecated/` holds scripts for techniques MITRE has revoked or deprecated
(for example T1562.008 → T1685.002); the manifest records each replacement.

## Usage

```bash
# Offline (no GCP needed)
SIMULATE_GCP=true ./T1078_004_cloud_accounts.sh

# Against a real project (creates and deletes real resources!)
PROJECT_SECURE=my-test-project ORG_ID=123456789012 ./T1078_004_cloud_accounts.sh

# All techniques with a scorecard
./run_coverage_tests.sh
```

See [GUIDE_SIMULATION.md](../../GUIDE_SIMULATION.md) for how to add a technique.
