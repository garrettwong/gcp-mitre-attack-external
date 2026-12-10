# Runs offline: the google provider is mocked.
mock_provider "google" {}

variables {
  access_policy             = "000000000002"
  protected_project_numbers = ["1234567890", "123456789012"]
}

run "dry_run_by_default" {
  command = plan

  assert {
    condition     = google_access_context_manager_service_perimeter.this.use_explicit_dry_run_spec
    error_message = "the perimeter must default to dry-run"
  }
  assert {
    condition     = length(google_access_context_manager_service_perimeter.this.spec) == 1 && length(google_access_context_manager_service_perimeter.this.status) == 0
    error_message = "dry-run must write spec, not status"
  }
  assert {
    condition     = google_access_context_manager_service_perimeter.this.spec[0].resources == toset(["projects/1234567890", "projects/123456789012"])
    error_message = "protected projects must be listed as projects/<number>"
  }
  assert {
    condition     = contains(google_access_context_manager_service_perimeter.this.spec[0].restricted_services, "storage.googleapis.com")
    error_message = "Cloud Storage must be restricted by default"
  }
  assert {
    condition     = output.perimeter_name == "accessPolicies/000000000002/servicePerimeters/mitre_secure" && !output.enforced
    error_message = "unexpected outputs"
  }
}

run "enforced" {
  command = plan

  variables {
    dry_run       = false
    access_levels = ["accessPolicies/000000000002/accessLevels/corp"]
  }

  assert {
    condition     = length(google_access_context_manager_service_perimeter.this.status) == 1 && length(google_access_context_manager_service_perimeter.this.spec) == 0
    error_message = "enforcement must write status, not spec"
  }
  assert {
    condition     = google_access_context_manager_service_perimeter.this.status[0].access_levels == toset(["accessPolicies/000000000002/accessLevels/corp"])
    error_message = "access levels must be passed through"
  }
}

run "rejects_project_ids" {
  command = plan

  variables {
    protected_project_numbers = ["my-project"]
  }

  expect_failures = [var.protected_project_numbers]
}
