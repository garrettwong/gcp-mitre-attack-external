output "audited_services" {
  description = "Services with audit logging configured."
  value       = var.services
}

output "sink_filter" {
  description = "Filter of the aggregated sink (null without a sink)."
  value       = local.sink_filter
}

output "sink_writer_identity" {
  description = "Service account that must be allowed to write to the sink destination (null without a sink)."
  value = one(concat(
    google_logging_organization_sink.this[*].writer_identity,
    google_logging_folder_sink.this[*].writer_identity,
    google_logging_project_sink.this[*].writer_identity,
  ))
}
