output "perimeter_name" {
  description = "Service perimeter resource name."
  value       = google_access_context_manager_service_perimeter.this.name
}

output "enforced" {
  description = "Whether the perimeter is enforced (false while in dry-run)."
  value       = !var.dry_run
}
