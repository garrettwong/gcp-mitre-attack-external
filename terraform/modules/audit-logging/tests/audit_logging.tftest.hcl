# Runs offline: the google provider is mocked.
mock_provider "google" {}

run "organization_with_sink" {
  command = plan

  variables {
    parent           = "organizations/123456789012"
    exempted_members = ["serviceAccount:pipeline@example-project.iam.gserviceaccount.com"]
    sink = {
      name        = "mitre-detections"
      destination = "logging.googleapis.com/projects/example-project/locations/global/buckets/security"
    }
  }

  assert {
    condition     = length(google_organization_iam_audit_config.this) == 1 && length(google_project_iam_audit_config.this) == 0
    error_message = "an organization parent must configure organization audit logging only"
  }
  assert {
    condition     = length(google_organization_iam_audit_config.this["allServices"].audit_log_config) == 3
    error_message = "ADMIN_READ, DATA_READ and DATA_WRITE must all be enabled"
  }
  assert {
    condition     = google_organization_iam_audit_config.this["allServices"].org_id == "123456789012"
    error_message = "org_id must come from the parent"
  }
  assert {
    condition     = length(google_logging_organization_sink.this) == 1 && google_logging_organization_sink.this[0].include_children
    error_message = "an organization sink must include children"
  }
  assert {
    condition     = strcontains(output.sink_filter, "cloudaudit.googleapis.com") && strcontains(output.sink_filter, "/logs/auditd")
    error_message = "the default sink filter must route audit and auditd logs"
  }
}

run "folder_without_sink" {
  command = plan

  variables {
    parent    = "folders/1234567890"
    log_types = ["DATA_READ"]
  }

  assert {
    condition     = length(google_folder_iam_audit_config.this) == 1 && length(google_organization_iam_audit_config.this) == 0
    error_message = "a folder parent must configure folder audit logging only"
  }
  assert {
    condition     = google_folder_iam_audit_config.this["allServices"].folder == "folders/1234567890"
    error_message = "folder must be the full folder resource name"
  }
  assert {
    condition     = output.sink_filter == null && length(google_logging_folder_sink.this) == 0
    error_message = "no sink without var.sink"
  }
}

run "project_with_custom_sink_filter" {
  command = plan

  variables {
    parent   = "projects/example-project"
    services = ["storage.googleapis.com", "secretmanager.googleapis.com"]
    sink = {
      name        = "audit"
      destination = "storage.googleapis.com/example-bucket"
      filter      = "logName:\"cloudaudit.googleapis.com\""
    }
  }

  assert {
    condition     = length(google_project_iam_audit_config.this) == 2
    error_message = "one audit config per service"
  }
  assert {
    condition     = google_logging_project_sink.this[0].filter == "logName:\"cloudaudit.googleapis.com\"" && google_logging_project_sink.this[0].unique_writer_identity
    error_message = "a project sink must use the custom filter and a unique writer identity"
  }
}

run "rejects_bad_log_types" {
  command = plan

  variables {
    parent    = "projects/example-project"
    log_types = ["ALL"]
  }

  expect_failures = [var.log_types]
}
