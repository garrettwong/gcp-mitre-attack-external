# Runs offline: the google provider is mocked.
mock_provider "google" {}

variables {
  project_id = "example-project"
}

run "alert_detections_by_default" {
  command = plan

  variables {
    notification_channels = ["projects/example-project/notificationChannels/1"]
  }

  assert {
    condition     = length(output.rule_names) == length([for r in jsondecode(file("../../baseline/detections.json")) : r if r.purpose == "alert"])
    error_message = "by default only the alert detections deploy, got ${length(output.rule_names)}"
  }
  assert {
    condition     = !contains(output.rule_names, "mitre_t1098_004")
    error_message = "hunting rules must not deploy by default"
  }
  assert {
    condition     = length(google_logging_metric.threshold) == length([for r in jsondecode(file("../../baseline/detections.json")) : r if r.purpose == "alert" && r.kind == "log_threshold"])
    error_message = "expected one metric per threshold detection"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1490_backup_deletion"].alert_strategy[0].notification_rate_limit[0].period == "300s"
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
    condition     = google_logging_metric.threshold["mitre_t1110_003_signin_failures_from_one_ip"].label_extractors["caller_ip"] == "EXTRACT(protoPayload.requestMetadata.callerIp)"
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

run "include_hunting" {
  command = plan

  variables {
    include_hunting = true
  }

  assert {
    condition     = length(output.rule_names) == length(jsondecode(file("../../baseline/detections.json")))
    error_message = "include_hunting must deploy every rule"
  }
  assert {
    condition     = google_monitoring_alert_policy.detection["mitre_t1098_004"].conditions[0].condition_matched_log[0].filter == "(logName:\"cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.setMetadata\")"
    error_message = "hunting policies must carry the telemetry filter"
  }
}

run "filters" {
  command = plan

  variables {
    minimum_severity = "CRITICAL"
    techniques       = ["T1490", "T1666", "T1082"]
    exclude_rules    = ["mitre_t1666_resource_hierarchy_move"]
    enabled          = false
  }

  assert {
    condition     = output.rule_names == tolist(["mitre_t1490_backup_deletion"])
    error_message = "unexpected rules: ${jsonencode(output.rule_names)}"
  }
  assert {
    condition     = length(output.threshold_metrics) == 0
    error_message = "no threshold detections selected"
  }
  assert {
    condition     = !google_monitoring_alert_policy.detection["mitre_t1490_backup_deletion"].enabled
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
