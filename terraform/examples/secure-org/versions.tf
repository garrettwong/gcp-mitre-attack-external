terraform {
  required_version = ">= 1.7"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.30"
    }
  }
}

provider "google" {
  # Org policy and audit config APIs bill quota to a project.
  billing_project       = var.monitoring_project_id
  user_project_override = true
}
