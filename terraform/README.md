# Terraform: the secure baseline as code

These modules deploy the **hardened ("secure") side** of the default-vs-secure comparison:
the preventive controls, telemetry and detections that
[`gcp-coverage-manifest.json`](../static/mitre/gcp-coverage-manifest.json) maps to the MITRE ATT&CK
IaaS techniques.

The modules contain no per-technique HCL. They read two data files generated from the manifest by
`make artifacts` (`scripts/mitre_coverage.py terraform`), so the manifest stays the single source of
truth:

| File | Contents |
|---|---|
| [`baseline/org-policies.json`](baseline/org-policies.json) | How to set each Organization Policy constraint the manifest uses, plus the techniques each one prevents |
| [`baseline/detections.json`](baseline/detections.json) | Every detection with its `purpose`: `alert` (custom detections) or `hunting` (per-technique telemetry rules), the same content as `static/mitre/detections/cloud-monitoring*/` |

## Modules

| Module | What it manages |
|---|---|
| [`modules/org-policies`](modules/org-policies) | `google_org_policy_policy` for every baseline constraint on an organization, folder or project |
| [`modules/audit-logging`](modules/audit-logging) | Data Access audit logs (`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`; off by default in Google Cloud, and many detections need them) and an optional aggregated log sink |
| [`modules/vpc-service-controls`](modules/vpc-service-controls) | A service perimeter around the secure projects (dry-run by default) |
| [`modules/detections`](modules/detections) | Cloud Monitoring alert policies for the custom detections: log-based for single-event rules, a labelled log-based metric plus PromQL for threshold rules. The per-technique hunting rules match routine administration too and are deployed only with `include_hunting = true` |

[`examples/secure-org`](examples/secure-org) wires all four together.

### Org policy settings

Each constraint in `baseline/org-policies.json` is one of:

* **enforced** (boolean constraints such as `compute.requireOsLogin`) or **deny all** (for example
  `compute.vmExternalIpAccess`). These are applied by default.
* a **list with a safe default** (for example `run.allowedIngress = internal, internal-and-cloud-load-balancing`).
  Also applied by default; override the values with `list_values`.
* **input required**: the module can't guess the value (your customer ID for
  `iam.allowedPolicyMemberDomains`, your regions for `gcp.resourceLocations`, ...). These are skipped
  until you supply `list_values`. The `skipped_constraints` output says what each one needs.
* **optional**: disruptive enough to need an explicit opt-in through `enable_optional`
  (`iam.disableServiceAccountCreation`).

Constraints that are enforced, deny-all or have a safe default are applied by default; the `skipped_constraints` output lists the rest and what each needs. Pilot on a folder (`policy_parent = "folders/ID"`)
before you apply to the whole organization.

## Usage

```bash
cd terraform/examples/secure-org
cp terraform.tfvars.example terraform.tfvars   # fill in your IDs
terraform init
terraform plan
```

The deploying identity needs Organization Policy Administrator, permission to set IAM audit configs
(for example Security Admin), Logging Admin and Monitoring Alert Policy Editor on the monitoring
project, and Access Context Manager Editor if you manage the perimeter.

The scripted alternative to the `detections` module is `scripts/deploy_alert_policies.sh`. Use one
or the other, not both.

## Tests

```bash
make terraform-test   # terraform fmt -check, then init / validate / test in every module
```

The `terraform test` suites use `mock_provider "google"`, so they plan every module offline, without
credentials. CI runs them on Terraform 1.7.5 (the minimum) and the latest release. The Python suite
(`tests/test_terraform.py`) checks that the baseline files match the manifest and that the modules
follow the conventions above.
