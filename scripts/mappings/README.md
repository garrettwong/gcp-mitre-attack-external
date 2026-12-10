# MITRE ATT&CK GCP Technique Simulations

One script per active MITRE ATT&CK (v19.1) IaaS technique. Each script:

1. **Prevention:** checks the controls the manifest maps to the technique, if any.
2. **Detection:** queries Security Command Center for the mapped finding
   categories (`query_scc_findings`, from the manifest).
3. **Simulation:** setup → execution → validation → teardown. Validation reads
   the audit log entries the detections match (`query_technique_telemetry`,
   from the manifest).

Some techniques can't be executed from the CLI. The password attacks
(T1110.x), for example, target Google sign-in. Those scripts say so and only
check controls and telemetry. Every simulation has been run against the
offline simulator; real-project runs are recorded in
[`live-validation.json`](../../static/mitre/live-validation.json).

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
