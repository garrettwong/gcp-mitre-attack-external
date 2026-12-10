variable "parent" {
  description = "Resource the policies are set on: organizations/ORG_ID, folders/FOLDER_ID or projects/PROJECT_ID."
  type        = string

  validation {
    condition     = can(regex("^(organizations|folders|projects)/[^/]+$", var.parent))
    error_message = "parent must look like organizations/ID, folders/ID or projects/ID."
  }
}

variable "baseline_file" {
  description = "Org policy baseline generated from the coverage manifest (scripts/mitre_coverage.py terraform). Defaults to terraform/baseline/org-policies.json."
  type        = string
  default     = null
}

variable "list_values" {
  description = <<-EOT
    Values for list constraints, keyed by constraint name without the constraints/ prefix.
    Required for constraints whose baseline "input" is set (for example
    iam.allowedPolicyMemberDomains or gcp.resourceLocations), which are skipped otherwise.
    For other list constraints the values replace the baseline default.
  EOT
  type        = map(list(string))
  default     = {}
}

variable "enable_optional" {
  description = "Optional (disruptive) constraints to apply anyway, for example iam.disableServiceAccountCreation."
  type        = set(string)
  default     = []
}

variable "exclude" {
  description = "Constraints to leave unmanaged."
  type        = set(string)
  default     = []
}
