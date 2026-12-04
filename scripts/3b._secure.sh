#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

run_gcloud services enable storage.googleapis.com
run_gcloud services enable accesscontextmanager.googleapis.com cloudresourcemanager.googleapis.com

# create bucket and upload files
run_gsutil mb -l us-west1 gs://"${PROJECT_ID}"-sensitive-ab16
run_gsutil -m cp -R . gs://"${PROJECT_ID}"-sensitive-ab16/
run_gsutil ls gs://"${PROJECT_ID}"-sensitive-ab16/

# check exfil bucket
run_gsutil ls gs://exfiltrater-gcs

# VPC service controls
ORG_ID=$(run_gcloud organizations list --format='value(ID)')
# run_gcloud access-context-manager policies create \
#     --organization $ORG_ID \
#     --title POLICY_TITLE
POLICY_ID=$(run_gcloud access-context-manager policies list --organization "$ORG_ID" --format="value(name)")
echo "$POLICY_ID"

run_gcloud access-context-manager perimeters create MITRESecureDemo \
    --title="MITRE Secure Demo Perimeter" \
    --resources="projects/${PROJECT_NUMBER}" \
    --restricted-services="storage.googleapis.com" \
    --policy="${POLICY_ID}" \
    --project "${PROJECT_ID}"
