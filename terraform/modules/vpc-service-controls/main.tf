# A VPC Service Controls perimeter around the secure projects. Defaults to
# dry-run mode so violations are logged (RESOURCES_NOT_IN_SAME_SERVICE_PERIMETER
# in the audit logs) before anything is blocked.

locals {
  config = {
    resources           = [for n in var.protected_project_numbers : "projects/${n}"]
    restricted_services = var.restricted_services
    access_levels       = var.access_levels
  }
}

resource "google_access_context_manager_service_perimeter" "this" {
  parent         = "accessPolicies/${var.access_policy}"
  name           = "accessPolicies/${var.access_policy}/servicePerimeters/${var.name}"
  title          = var.title
  perimeter_type = "PERIMETER_TYPE_REGULAR"

  use_explicit_dry_run_spec = var.dry_run

  dynamic "status" {
    for_each = var.dry_run ? [] : [local.config]
    content {
      resources           = status.value.resources
      restricted_services = status.value.restricted_services
      access_levels       = status.value.access_levels

      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = ["RESTRICTED-SERVICES"]
      }
    }
  }

  dynamic "spec" {
    for_each = var.dry_run ? [local.config] : []
    content {
      resources           = spec.value.resources
      restricted_services = spec.value.restricted_services
      access_levels       = spec.value.access_levels

      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = ["RESTRICTED-SERVICES"]
      }
    }
  }
}
