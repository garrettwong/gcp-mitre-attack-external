variable "parent" {
  description = "Where to enable audit logging: organizations/ORG_ID, folders/FOLDER_ID or projects/PROJECT_ID."
  type        = string

  validation {
    condition     = can(regex("^(organizations|folders|projects)/[^/]+$", var.parent))
    error_message = "parent must look like organizations/ID, folders/ID or projects/ID."
  }
}

variable "services" {
  description = "Services to enable Data Access audit logs for. allServices covers every service."
  type        = list(string)
  default     = ["allServices"]
}

variable "log_types" {
  description = "Audit log types to enable. Many detections read DATA_READ / DATA_WRITE (Data Access) logs, which are off by default."
  type        = list(string)
  default     = ["ADMIN_READ", "DATA_READ", "DATA_WRITE"]

  validation {
    condition     = length(var.log_types) > 0 && alltrue([for t in var.log_types : contains(["ADMIN_READ", "DATA_READ", "DATA_WRITE"], t)])
    error_message = "log_types must be a non-empty subset of ADMIN_READ, DATA_READ, DATA_WRITE."
  }
}

variable "exempted_members" {
  description = "Principals exempted from Data Access logging (for example a high-volume pipeline service account)."
  type        = list(string)
  default     = []
}

variable "sink" {
  description = <<-EOT
    Optional aggregated log sink that routes the logs the detections read to a central destination
    (a Logging bucket, BigQuery dataset, Pub/Sub topic or Cloud Storage bucket, as a full destination
    URI such as logging.googleapis.com/projects/P/locations/global/buckets/B). Grant the output
    sink_writer_identity write access on the destination.
  EOT
  type = object({
    name        = string
    destination = string
    filter      = optional(string)
  })
  default = null
}
