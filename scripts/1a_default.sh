#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"


PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

run_gcloud services enable compute.googleapis.com \
    --project "${PROJECT_ID}"

SERVICE_ACCOUNT_EMAIL="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
run_gcloud iam service-accounts keys create key.json --iam-account "$SERVICE_ACCOUNT_EMAIL"
