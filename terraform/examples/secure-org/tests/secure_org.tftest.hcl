# Plans the whole secure baseline offline (mocked google provider).
mock_provider "google" {}

variables {
  org_id                = "123456789012"
  monitoring_project_id = "example-security-project"
}

run "minimal" {
  command = plan

  assert {
    condition     = length(output.applied_org_policies) == 23
    error_message = "expected the 23 default org policies"
  }
  assert {
    condition     = length(output.detections) == 128
    error_message = "expected every detection"
  }
  assert {
    condition     = output.perimeter == null && output.sink_writer_identity == null
    error_message = "no perimeter or sink unless configured"
  }
}

run "full" {
  command = plan

  variables {
    policy_parent              = "folders/1234567890"
    org_policy_values          = { "iam.allowedPolicyMemberDomains" = ["C0123abcd"], "gcp.resourceLocations" = ["in:us-locations"] }
    enable_optional_policies   = ["iam.disableServiceAccountCreation"]
    log_sink_destination       = "logging.googleapis.com/projects/example-security-project/locations/global/buckets/security"
    access_policy              = "000000000002"
    perimeter_project_numbers  = ["1234567890"]
    enforce_perimeter          = true
    minimum_detection_severity = "ERROR"
  }

  assert {
    condition     = length(output.applied_org_policies) == 26
    error_message = "expected 23 defaults + 2 inputs + 1 optional"
  }
  assert {
    condition     = output.perimeter == "accessPolicies/000000000002/servicePerimeters/mitre_secure"
    error_message = "perimeter must be created when access_policy is set"
  }
  assert {
    condition     = length(output.detections) < 128
    error_message = "minimum severity must filter detections"
  }
}
