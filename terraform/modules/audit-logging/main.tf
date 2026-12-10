# Data Access audit logs (off by default in Google Cloud) and an optional
# aggregated sink. Most technique detections in this repository read
# Admin Activity or Data Access audit logs; guest-level ones read the Ops
# Agent auditd log, and the load balancer flood rule reads request logs.

locals {
  parent_type = split("/", var.parent)[0]
  parent_id   = split("/", var.parent)[1]

  # Logs the exported detections match on.
  default_sink_filter = join(" OR ", [
    "logName:\"cloudaudit.googleapis.com\"",
    "logName:\"/logs/auditd\"",
    "logName:\"/logs/requests\"",
  ])
  sink_filter = var.sink == null ? null : coalesce(var.sink.filter, local.default_sink_filter)
}

resource "google_organization_iam_audit_config" "this" {
  for_each = local.parent_type == "organizations" ? toset(var.services) : toset([])

  org_id  = local.parent_id
  service = each.value

  dynamic "audit_log_config" {
    for_each = var.log_types
    content {
      log_type         = audit_log_config.value
      exempted_members = audit_log_config.value == "ADMIN_READ" ? [] : var.exempted_members
    }
  }
}

resource "google_folder_iam_audit_config" "this" {
  for_each = local.parent_type == "folders" ? toset(var.services) : toset([])

  folder  = var.parent
  service = each.value

  dynamic "audit_log_config" {
    for_each = var.log_types
    content {
      log_type         = audit_log_config.value
      exempted_members = audit_log_config.value == "ADMIN_READ" ? [] : var.exempted_members
    }
  }
}

resource "google_project_iam_audit_config" "this" {
  for_each = local.parent_type == "projects" ? toset(var.services) : toset([])

  project = local.parent_id
  service = each.value

  dynamic "audit_log_config" {
    for_each = var.log_types
    content {
      log_type         = audit_log_config.value
      exempted_members = audit_log_config.value == "ADMIN_READ" ? [] : var.exempted_members
    }
  }
}

resource "google_logging_organization_sink" "this" {
  count = var.sink != null && local.parent_type == "organizations" ? 1 : 0

  name             = var.sink.name
  org_id           = local.parent_id
  destination      = var.sink.destination
  filter           = local.sink_filter
  include_children = true
}

resource "google_logging_folder_sink" "this" {
  count = var.sink != null && local.parent_type == "folders" ? 1 : 0

  name             = var.sink.name
  folder           = local.parent_id
  destination      = var.sink.destination
  filter           = local.sink_filter
  include_children = true
}

resource "google_logging_project_sink" "this" {
  count = var.sink != null && local.parent_type == "projects" ? 1 : 0

  name                   = var.sink.name
  project                = local.parent_id
  destination            = var.sink.destination
  filter                 = local.sink_filter
  unique_writer_identity = true
}
