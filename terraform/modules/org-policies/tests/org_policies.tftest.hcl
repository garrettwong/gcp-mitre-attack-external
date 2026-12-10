# Runs offline: the google provider is mocked.
mock_provider "google" {}

variables {
  parent = "organizations/123456789012"
}

run "defaults_skip_input_and_optional_constraints" {
  command = plan

  assert {
    condition     = length(output.applied_constraints) == 23
    error_message = "expected 23 constraints applied by default, got ${length(output.applied_constraints)}"
  }
  assert {
    condition     = google_org_policy_policy.baseline["compute.requireOsLogin"].spec[0].rules[0].enforce == "TRUE"
    error_message = "boolean constraints must be enforced"
  }
  assert {
    condition     = google_org_policy_policy.baseline["compute.vmExternalIpAccess"].spec[0].rules[0].deny_all == "TRUE"
    error_message = "deny_all list constraints must deny all"
  }
  assert {
    condition     = contains(google_org_policy_policy.baseline["run.allowedIngress"].spec[0].rules[0].values[0].allowed_values, "internal")
    error_message = "list constraints with defaults must use them"
  }
  assert {
    condition     = google_org_policy_policy.baseline["compute.requireOsLogin"].name == "organizations/123456789012/policies/compute.requireOsLogin"
    error_message = "policy name must be under the parent"
  }
  assert {
    condition     = startswith(output.skipped_constraints["iam.allowedPolicyMemberDomains"], "needs list_values (allowed_values)")
    error_message = "input constraints must be skipped without list_values"
  }
  assert {
    condition     = output.skipped_constraints["iam.disableServiceAccountCreation"] == "optional: add to enable_optional to apply"
    error_message = "optional constraints must be skipped unless enabled"
  }
  assert {
    condition     = contains(output.techniques_by_constraint["compute.requireOsLogin"], "T1098.004")
    error_message = "constraints must carry the techniques they prevent"
  }
}

run "inputs_overrides_optional_and_exclusions" {
  command = plan

  variables {
    parent = "folders/1234567890"
    list_values = {
      "iam.allowedPolicyMemberDomains" = ["C0123abcd"]
      "gcp.restrictNonCmekServices"    = ["storage.googleapis.com"]
      "compute.vmExternalIpAccess"     = ["projects/example-project/zones/us-east1-b/instances/bastion"]
      "run.allowedIngress"             = ["internal"]
    }
    enable_optional = ["iam.disableServiceAccountCreation"]
    exclude         = ["compute.requireShieldedVm"]
  }

  assert {
    condition     = length(output.applied_constraints) == 23 + 2 + 1 - 1
    error_message = "unexpected number of applied constraints: ${length(output.applied_constraints)}"
  }
  assert {
    condition     = google_org_policy_policy.baseline["iam.allowedPolicyMemberDomains"].spec[0].rules[0].values[0].allowed_values == tolist(["C0123abcd"])
    error_message = "input allowed_values must come from list_values"
  }
  assert {
    condition     = google_org_policy_policy.baseline["gcp.restrictNonCmekServices"].spec[0].rules[0].values[0].denied_values == tolist(["storage.googleapis.com"])
    error_message = "input denied_values must come from list_values"
  }
  assert {
    condition     = google_org_policy_policy.baseline["compute.vmExternalIpAccess"].spec[0].rules[0].values[0].allowed_values == tolist(["projects/example-project/zones/us-east1-b/instances/bastion"])
    error_message = "list_values must replace deny_all with an allow-list"
  }
  assert {
    condition     = google_org_policy_policy.baseline["run.allowedIngress"].spec[0].rules[0].values[0].allowed_values == tolist(["internal"])
    error_message = "list_values must override list defaults"
  }
  assert {
    condition     = contains(output.applied_constraints, "iam.disableServiceAccountCreation")
    error_message = "enable_optional must apply optional constraints"
  }
  assert {
    condition     = output.skipped_constraints["compute.requireShieldedVm"] == "excluded"
    error_message = "excluded constraints must be skipped"
  }
}

run "rejects_unknown_list_values" {
  command = plan

  variables {
    list_values = { "compute.requireOsLogin" = ["x"] }
  }

  expect_failures = [terraform_data.input_check]
}

run "rejects_unknown_constraint_names" {
  command = plan

  variables {
    exclude = ["compute.notARealConstraint"]
  }

  expect_failures = [terraform_data.input_check]
}

run "rejects_bad_parent" {
  command = plan

  variables {
    parent = "organization/1"
  }

  expect_failures = [var.parent]
}
