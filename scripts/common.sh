#!/usr/bin/env bash

# common.sh - Shared logic for GCP MITRE ATT&CK scripts

# 1. Environment Setup
export PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 2. Configuration
if [ -f "${PROJECT_ROOT}/config.env" ]; then
    source "${PROJECT_ROOT}/config.env"
else
    # Default fallback values for demo purposes
    export PROJECT_DEFAULT="${PROJECT_DEFAULT:-mitre-default}"
    export PROJECT_SECURE="${PROJECT_SECURE:-mitre-secure}"
fi

# 3. Simulation Mode Detection
if [ "$FORCE_SIMULATE" = "true" ] || [ "$SIMULATE_GCP" = "true" ]; then
    export SIMULATE_GCP=true
else
    export SIMULATE_GCP=false
fi

# 4. Helper Functions
run_gcloud() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo -e "\033[34m[MOCK gcloud]\033[0m $@"
        generate_mock_audit_log "gcloud" "$@"
        return 0
    else
        gcloud "$@"
    fi
}

run_gsutil() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo -e "\033[34m[MOCK gsutil]\033[0m $@"
        generate_mock_audit_log "gsutil" "$@"
        return 0
    else
        gsutil "$@"
    fi
}

generate_mock_audit_log() {
    local tool=$1
    shift
    local cmd="$@"
    local log_file="${PROJECT_ROOT}/logs/audit_logs.json"
    mkdir -p "$(dirname "$log_file")"
    
    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local method="google.cloud.GenericMethod"
    
    # Enhanced pattern matching for realistic logs
    if [[ "$cmd" == *"instances create"* ]]; then method="v1.compute.instances.insert"; fi
    if [[ "$cmd" == *"instances delete"* ]]; then method="v1.compute.instances.delete"; fi
    if [[ "$cmd" == *"iam service-accounts keys create"* ]]; then method="google.iam.admin.v1.CreateServiceAccountKey"; fi
    if [[ "$cmd" == *"projects add-iam-policy-binding"* ]]; then method="SetIamPolicy"; fi
    if [[ "$cmd" == *"logging read"* ]]; then method="google.logging.v2.LoggingServiceV2.ListLogs"; fi
    if [[ "$cmd" == *"storage buckets create"* ]]; then method="storage.buckets.create"; fi
    if [[ "$cmd" == *"org-policies set-policy"* ]]; then method="google.cloud.orgpolicy.v2.OrgPolicy.UpdateProjectPolicy"; fi
    
    echo "{\"timestamp\": \"$timestamp\", \"tool\": \"$tool\", \"command\": \"$cmd\", \"method\": \"$method\", \"status\": \"SUCCESS (SIMULATED)\"}" >> "$log_file"
}

get_project_number() {
    local project_id=$1
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo "1234567890" 
    else
        gcloud projects describe ${project_id} --format="get(projectNumber)" 2>/dev/null || echo "1234567890"
    fi
}
