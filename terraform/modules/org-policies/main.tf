# Organization Policies that the coverage manifest relies on as preventive
# controls for MITRE ATT&CK IaaS techniques. The settings come from
# terraform/baseline/org-policies.json, which is generated from
# static/mitre/gcp-coverage-manifest.json (`make artifacts`).

locals {
  baseline_file = coalesce(var.baseline_file, "${path.module}/../../baseline/org-policies.json")
  baseline      = { for p in jsondecode(file(local.baseline_file)) : p.constraint => p }

  skipped = merge(
    { for c in var.exclude : c => "excluded" if contains(keys(local.baseline), c) },
    {
      for c, p in local.baseline : c => "optional: add to enable_optional to apply"
      if !contains(var.exclude, c) && p.optional && !contains(var.enable_optional, c)
    },
    {
      for c, p in local.baseline : c => "needs list_values (${p.input}), for example ${jsonencode(p.example)}"
      if !contains(var.exclude, c) && p.input != null && !contains(keys(var.list_values), c)
    },
  )

  policies = {
    for c, p in local.baseline : c => {
      kind     = p.kind
      deny_all = p.deny_all && lookup(var.list_values, c, null) == null
      allowed_values = (
        lookup(var.list_values, c, null) != null && !(p.input == "denied_values" || p.denied_values != null)
        ? var.list_values[c]
        : (p.allowed_values == null ? null : [for v in p.allowed_values : tostring(v)])
      )
      denied_values = (
        lookup(var.list_values, c, null) != null && (p.input == "denied_values" || p.denied_values != null)
        ? var.list_values[c]
        : (p.denied_values == null ? null : [for v in p.denied_values : tostring(v)])
      )
      techniques = p.techniques
    }
    if !contains(keys(local.skipped), c)
  }

  unknown_list_values = [
    for c in keys(var.list_values) : c
    if !contains(keys(local.baseline), c) || try(local.baseline[c].kind, "") != "list"
  ]
  unknown_names = [
    for c in setunion(var.enable_optional, var.exclude) : c if !contains(keys(local.baseline), c)
  ]
}

resource "terraform_data" "input_check" {
  input = sort(keys(local.policies))

  lifecycle {
    precondition {
      condition     = length(local.unknown_list_values) == 0
      error_message = "list_values has entries that are not list constraints in the baseline: ${join(", ", local.unknown_list_values)}."
    }
    precondition {
      condition     = length(local.unknown_names) == 0
      error_message = "enable_optional / exclude name constraints that are not in the baseline: ${join(", ", local.unknown_names)}."
    }
  }
}

resource "google_org_policy_policy" "baseline" {
  for_each = local.policies

  name   = "${var.parent}/policies/${each.key}"
  parent = var.parent

  spec {
    dynamic "rules" {
      for_each = each.value.kind == "boolean" ? [true] : []
      content {
        enforce = "TRUE"
      }
    }

    dynamic "rules" {
      for_each = each.value.kind == "list" && each.value.deny_all ? [true] : []
      content {
        deny_all = "TRUE"
      }
    }

    dynamic "rules" {
      for_each = each.value.kind == "list" && !each.value.deny_all ? [true] : []
      content {
        values {
          allowed_values = each.value.allowed_values
          denied_values  = each.value.denied_values
        }
      }
    }
  }

  depends_on = [terraform_data.input_check]
}
