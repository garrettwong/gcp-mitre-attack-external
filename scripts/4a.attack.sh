#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# auth
# Scenario 4a (default project) — T1578.002 Create Cloud Instance with the
# leaked key from scenario 1: any region, any external IP.
export MITRE_TECHNIQUE="T1578.002"
expect_allowed "authenticate with leaked service account key" \
    run_gcloud auth activate-service-account --key-file key.json

expect_allowed "create VM in us-central1 with an external IP" \
run_gcloud beta compute \
    --project="${PROJECT_ID}" instances create instance-2 \
    --zone=us-central1-a --machine-type=e2-medium \
    --subnet=default --maintenance-policy=MIGRATE \
    --service-account="${PROJECT_NUMBER}"-compute@developer.gserviceaccount.com \
    --scopes=https://www.googleapis.com/auth/devstorage.read_only,https://www.googleapis.com/auth/logging.write,https://www.googleapis.com/auth/monitoring.write,https://www.googleapis.com/auth/servicecontrol,https://www.googleapis.com/auth/service.management.readonly,https://www.googleapis.com/auth/trace.append \
    --image-family=debian-10 \
    --image-project=debian-cloud --boot-disk-size=10GB \
    --boot-disk-type=pd-balanced --boot-disk-device-name=default-123 \
    --no-shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --reservation-affinity=any

finish_controls
