output "rule_names" {
  description = "Detections deployed."
  value       = sort(keys(local.rules))
}

output "threshold_metrics" {
  description = "Log-based metrics created for threshold detections."
  value       = sort(keys(local.thresholds))
}

output "alert_policy_ids" {
  description = "Alert policy resource names, by rule name."
  value       = { for name, p in google_monitoring_alert_policy.detection : name => p.name }
}
