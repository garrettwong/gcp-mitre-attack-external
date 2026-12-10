output "applied_org_policies" {
  description = "Org policy constraints managed."
  value       = module.org_policies.applied_constraints
}

output "skipped_org_policies" {
  description = "Baseline constraints not applied, with the reason (supply org_policy_values / enable_optional_policies to apply them)."
  value       = module.org_policies.skipped_constraints
}

output "sink_writer_identity" {
  description = "Grant this identity write access on log_sink_destination."
  value       = module.audit_logging.sink_writer_identity
}

output "perimeter" {
  description = "VPC Service Controls perimeter (null when not managed)."
  value       = one(module.vpc_service_controls[*].perimeter_name)
}

output "detections" {
  description = "Detections deployed as alert policies."
  value       = module.detections.rule_names
}
