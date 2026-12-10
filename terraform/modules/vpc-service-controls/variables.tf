variable "access_policy" {
  description = "Access Context Manager access policy number (accessPolicies/<number>)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.access_policy))
    error_message = "access_policy must be the numeric access policy ID."
  }
}

variable "name" {
  description = "Perimeter ID (letters, digits and underscores)."
  type        = string
  default     = "mitre_secure"

  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_]{0,49}$", var.name))
    error_message = "name must start with a letter and contain only letters, digits and underscores."
  }
}

variable "title" {
  description = "Human-readable perimeter title."
  type        = string
  default     = "MITRE ATT&CK secure perimeter"
}

variable "protected_project_numbers" {
  description = "Project numbers (not IDs) inside the perimeter."
  type        = list(string)

  validation {
    condition     = length(var.protected_project_numbers) > 0 && alltrue([for p in var.protected_project_numbers : can(regex("^[0-9]+$", p))])
    error_message = "protected_project_numbers must be a non-empty list of numeric project numbers."
  }
}

variable "restricted_services" {
  description = "APIs whose data cannot cross the perimeter. The default covers the collection, exfiltration and credential techniques the manifest maps to VPC Service Controls (T1530, T1537, T1074, T1213, T1528, T1550, T1555.006, ...)."
  type        = list(string)
  default = [
    "storage.googleapis.com",
    "bigquery.googleapis.com",
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "sqladmin.googleapis.com",
    "cloudfunctions.googleapis.com",
    "run.googleapis.com",
    "iamcredentials.googleapis.com",
    "cloudkms.googleapis.com",
    "logging.googleapis.com",
  ]
}

variable "access_levels" {
  description = "Access level names (accessPolicies/<n>/accessLevels/<name>) allowed to reach the protected services from outside (T1556.009, T1550.001)."
  type        = list(string)
  default     = []
}

variable "dry_run" {
  description = "Write the configuration as a dry-run spec (violations are logged, not blocked). Review the dry-run violations, then set to false to enforce."
  type        = bool
  default     = true
}
