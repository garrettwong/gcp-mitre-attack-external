# One Cloud Monitoring alert policy per MITRE ATT&CK detection, from
# terraform/baseline/detections.json (generated from the coverage manifest;
# the same content as static/mitre/detections/cloud-monitoring/).
#
#   log_match      log-based alert policy (fires on every matching entry,
#                  at most once per 5 minutes per label set)
#   log_threshold  labelled log-based metric + PromQL alert policy
#
# Only the "alert" detections are deployed by default; the per-technique
# "hunting" rules match routine administration too (include_hunting).

locals {
  detections_file = coalesce(var.detections_file, "${path.module}/../../baseline/detections.json")
  severity_rank   = { WARNING = 1, ERROR = 2, CRITICAL = 3 }

  rules = {
    for r in jsondecode(file(local.detections_file)) : r.name => r
    if(r.purpose == "alert" || var.include_hunting)
    && local.severity_rank[r.severity] >= local.severity_rank[var.minimum_severity]
    && (length(var.techniques) == 0 || contains(var.techniques, r.technique))
    && !contains(var.exclude_rules, r.name)
  }
  thresholds = { for name, r in local.rules : name => r if r.kind == "log_threshold" }
}

resource "google_logging_metric" "threshold" {
  for_each = local.thresholds

  project     = var.project_id
  name        = each.key
  description = each.value.description
  filter      = each.value.filter

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = each.value.metric_label
      value_type  = "STRING"
      description = "Value the threshold is counted per"
    }
  }

  label_extractors = {
    (each.value.metric_label) = each.value.metric_label_extractor
  }
}

resource "google_monitoring_alert_policy" "detection" {
  for_each = local.rules

  project               = var.project_id
  display_name          = each.value.display_name
  combiner              = "OR"
  severity              = each.value.severity
  enabled               = var.enabled
  notification_channels = var.notification_channels

  user_labels = {
    managed_by      = "gcp-mitre-attack"
    mitre_technique = each.key
  }

  documentation {
    content   = each.value.documentation
    mime_type = "text/markdown"
  }

  dynamic "conditions" {
    for_each = each.value.kind == "log_match" ? [each.value] : []
    content {
      display_name = conditions.value.condition_name
      condition_matched_log {
        filter           = conditions.value.filter
        label_extractors = conditions.value.label_extractors
      }
    }
  }

  dynamic "conditions" {
    for_each = each.value.kind == "log_threshold" ? [each.value] : []
    content {
      display_name = conditions.value.condition_name
      condition_prometheus_query_language {
        query               = conditions.value.promql
        duration            = "0s"
        evaluation_interval = "60s"
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"

    # Log-based alert policies require a notification rate limit.
    dynamic "notification_rate_limit" {
      for_each = each.value.kind == "log_match" ? [true] : []
      content {
        period = "300s"
      }
    }
  }

  depends_on = [google_logging_metric.threshold]
}
