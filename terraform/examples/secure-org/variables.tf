variable "org_id" {
  description = "Numeric organization ID."
  type        = string
}

variable "policy_parent" {
  description = "Where to apply the org policies and audit logging (defaults to the organization). Use folders/ID to pilot on a folder first."
  type        = string
  default     = null
}

variable "monitoring_project_id" {
  description = "Project that hosts the detections (log-based metrics and alert policies)."
  type        = string
}

variable "notification_channels" {
  description = "Notification channels for the alert policies."
  type        = list(string)
  default     = []
}

variable "org_policy_values" {
  description = "list_values for the org-policies module (allowed customer IDs, resource locations, ...)."
  type        = map(list(string))
  default     = {}
}

variable "enable_optional_policies" {
  description = "Optional org policies to apply (for example iam.disableServiceAccountCreation)."
  type        = set(string)
  default     = []
}

variable "log_sink_destination" {
  description = "Optional central destination for an aggregated log sink (for example logging.googleapis.com/projects/P/locations/global/buckets/B)."
  type        = string
  default     = null
}

variable "access_policy" {
  description = "Access Context Manager policy number. Leave null to skip the VPC Service Controls perimeter."
  type        = string
  default     = null
}

variable "perimeter_project_numbers" {
  description = "Project numbers to place inside the VPC Service Controls perimeter."
  type        = list(string)
  default     = []
}

variable "enforce_perimeter" {
  description = "Enforce the perimeter (false keeps it in dry-run)."
  type        = bool
  default     = false
}

variable "deploy_hunting_rules" {
  description = "Also deploy the per-technique hunting rules as alert policies (they match routine administration too)."
  type        = bool
  default     = false
}

variable "minimum_detection_severity" {
  description = "Deploy detections at or above this severity."
  type        = string
  default     = "WARNING"
}
