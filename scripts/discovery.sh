#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

function discover_iam() {
    ORG_ID=$1
    SERVICE_ACCOUNT_EMAIL=$2
    
    run_gcloud beta asset search-all-iam-policies \
        --scope=organizations/"$ORG_ID" \
        --query="policy:${SERVICE_ACCOUNT_EMAIL}"

    run_gcloud beta asset search-all-resources --scope="organizations/${ORG_ID}" --format=json --asset-types="*/Project" --query='location:us-central1'
    run_gcloud beta asset search-all-resources --scope="organizations/${ORG_ID}" --format=json --asset-types="cloudresourcemanager.googleapis.com/Project" --query='location:us-central1'
    run_gcloud beta asset search-all-resources --scope="organizations/${ORG_ID}" --format=json --asset-types="cloudresourcemanager.googleapis.com/Project"
    run_gcloud beta asset search-all-resources --scope="organizations/${ORG_ID}" --format=json --asset-types="compute.googleapis.com/Subnetwork"
}
