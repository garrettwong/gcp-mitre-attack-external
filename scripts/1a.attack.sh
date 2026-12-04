#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# Fail fast: the key is created by 1a_default.sh. Without it the activate
# call below fails with a cryptic gcloud error (real mode only — the
# simulation mock needs no key file).
if [ "${SIMULATE_GCP}" != "true" ] && [ ! -f key.json ]; then
    echo "[-] key.json not found in $(pwd): run 1a_default.sh first to create the service account key." >&2
    exit 1
fi

run_gcloud auth activate-service-account --key-file key.json
run_gcloud auth list
run_gcloud projects get-iam-policy "$PROJECT_ID"