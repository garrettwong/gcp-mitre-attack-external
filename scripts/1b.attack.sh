#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# Enable Service Account Key Creation Org POLICY
SERVICE_ACCOUNT_EMAIL="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

run_gcloud auth activate-service-account --key-file key2.json
run_gcloud auth list

# fails: no permission (Disable Automatic IAM Grant)
run_gcloud projects get-iam-policy "$PROJECT_ID"
