# Runs offline: the google provider is mocked.
mock_provider "google" {}

variables {
  project_id = "example-project"
}

run "all_detections" {
  command = plan

  variables {
    notification_channels = ["projects/example-project/notificationChannels/1"]
  }

  assert {
    condition     = length(output.rule_names) == 128
    error_message = "expected all 128 detections, got ${length(output.rule_names)}"
  }
  assert {
    condition     = length(google_logging_metric.threshold) == 16
    error_message = "expected one metric per threshold detection"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1098_004"].conditions[0].condition_matched_log[0].filter == "(logName:\"cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.setMetadata\")"
    error_message = "log_match policies must carry the detection filter"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1098_004"].alert_strategy[0].notification_rate_limit[0].period == "300s"
    error_message = "log-based alert policies need a notification rate limit"
  }
  assert {
    condition     = startswith(google_monitoring_alert_policy.detection["mitre_t1082_compute_inventory_burst"].conditions[0].condition_prometheus_query_language[0].query, "sum by (principal) (increase(logging_googleapis_com:user_mitre_t1082_compute_inventory_burst[10m]))")
    error_message = "threshold policies must query their log-based metric"
  }
  assert {
    condition     = length(google_monitoring_alert_policy.detection["mitre_t1082_compute_inventory_burst"].alert_strategy[0].notification_rate_limit) == 0
    error_message = "PromQL policies take no notification rate limit"
  }
  assert {
    condition     = google_logging_metric.threshold["mitre_t1082_compute_inventory_burst"].label_extractors["principal"] == "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
    error_message = "threshold metrics must extract the group-by label"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1490_backup_deletion"].severity == "CRITICAL"
    error_message = "severity must come from the detection"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1490_backup_deletion"].notification_channels == tolist(["projects/example-project/notificationChannels/1"])
    error_message = "notification channels must be attached"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1040_guest_packet_capture"].conditions[0].condition_matched_log[0].label_extractors["command"] == "EXTRACT(textPayload)"
    error_message = "guest detections must extract the command line"
  }
}

run "filters" {
  command = plan

  variables {
    minimum_severity = "CRITICAL"
    techniques       = ["T1490", "T1666", "T1082"]
    exclude_rules    = ["mitre_t1666"]
    enabled          = false
  }

  assert {
    condition     = output.rule_names == tolist(["mitre_t1490", "mitre_t1490_backup_deletion", "mitre_t1666_resource_hierarchy_move"])
    error_message = "unexpected rules: ${jsonencode(output.rule_names)}"
  }
  assert {
    condition     = length(output.threshold_metrics) == 0
    error_message = "no threshold detections selected"
  }
  assert {
    condition     = !google_monitoring_alert_policy.detection["mitre_t1490"].enabled
    error_message = "enabled=false must create disabled policies"
  }
}

run "rejects_bad_severity" {
  command = plan

  variables {
    minimum_severity = "HIGH"
  }

  expect_failures = [var.minimum_severity]
}
