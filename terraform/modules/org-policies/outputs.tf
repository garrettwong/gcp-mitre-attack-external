output "applied_constraints" {
  description = "Constraints this module manages."
  value       = sort(keys(local.policies))
}

output "skipped_constraints" {
  description = "Baseline constraints not applied, with the reason."
  value       = local.skipped
}

output "techniques_by_constraint" {
  description = "MITRE ATT&CK techniques each applied constraint helps prevent."
  value       = { for c, p in local.policies : c => p.techniques }
}

output "policy_names" {
  description = "Resource names of the org policies."
  value       = { for c, p in google_org_policy_policy.baseline : c => p.name }
}
