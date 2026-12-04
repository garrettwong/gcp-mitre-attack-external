#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

run_gcloud services enable storage.googleapis.com \
    --project "${PROJECT_ID}"

# create bucket and upload files
run_gsutil mb gs://"${PROJECT_ID}"-sensitive-ab16
run_gsutil cp -R . gs://"${PROJECT_ID}"-sensitive-ab16/
run_gsutil ls gs://"${PROJECT_ID}"-sensitive-ab16/

# check exfil bucket
run_gsutil ls gs://exfiltrater-gcs