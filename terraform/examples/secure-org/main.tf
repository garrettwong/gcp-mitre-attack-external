# The hardened ("secure") side of the default-vs-secure comparison, as code:
# the preventive controls, telemetry and detections that the coverage
# manifest maps to every MITRE ATT&CK IaaS technique.

locals {
  parent = coalesce(var.policy_parent, "organizations/${var.org_id}")
}

module "org_policies" {
  source = "../../modules/org-policies"

  parent          = local.parent
  list_values     = var.org_policy_values
  enable_optional = var.enable_optional_policies
}

module "audit_logging" {
  source = "../../modules/audit-logging"

  parent = local.parent
  sink = var.log_sink_destination == null ? null : {
    name        = "mitre-attack-detections"
    destination = var.log_sink_destination
  }
}

module "vpc_service_controls" {
  source = "../../modules/vpc-service-controls"
  count  = var.access_policy == null ? 0 : 1

  access_policy             = var.access_policy
  protected_project_numbers = var.perimeter_project_numbers
  dry_run                   = !var.enforce_perimeter
}

module "detections" {
  source = "../../modules/detections"

  project_id            = var.monitoring_project_id
  notification_channels = var.notification_channels
  minimum_severity      = var.minimum_detection_severity
  include_hunting       = var.deploy_hunting_rules
}
