variable "project_id" {
  description = "Project that hosts the log-based metrics and alert policies (usually the project, or log-bucket scoping project, that sees the logs)."
  type        = string
}

variable "detections_file" {
  description = "Detections generated from the coverage manifest (scripts/mitre_coverage.py terraform). Defaults to terraform/baseline/detections.json."
  type        = string
  default     = null
}

variable "notification_channels" {
  description = "Notification channel resource names attached to every alert policy."
  type        = list(string)
  default     = []
}

variable "minimum_severity" {
  description = "Deploy only detections at or above this severity (WARNING deploys everything)."
  type        = string
  default     = "WARNING"

  validation {
    condition     = contains(["WARNING", "ERROR", "CRITICAL"], var.minimum_severity)
    error_message = "minimum_severity must be WARNING, ERROR or CRITICAL."
  }
}

variable "techniques" {
  description = "Deploy only these ATT&CK technique IDs (empty means all)."
  type        = set(string)
  default     = []
}

variable "exclude_rules" {
  description = "Rule names to skip (for example mitre_t1082 if it is too noisy for you)."
  type        = set(string)
  default     = []
}

variable "include_hunting" {
  description = "Also deploy the per-technique hunting rules. They match every call to a technique's audited API methods, including routine administration, so they are off by default."
  type        = bool
  default     = false
}

variable "enabled" {
  description = "Create the alert policies enabled."
  type        = bool
  default     = true
}
