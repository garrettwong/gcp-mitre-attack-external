#!/usr/bin/env bash

# common.sh - Shared logic for GCP MITRE ATT&CK scripts
#
# Fail fast: an unexpected command failure, an unset variable, or a
# failed pipeline stage aborts the script instead of letting later
# commands run against a half-configured project. Commands that
# legitimately tolerate failure use `cmd || true` (with a comment
# explaining why) or an explicit `if` test.
set -euo pipefail

# 1. Environment Setup
export PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Ambient variables read (but not always set) across the repo. Default
# them here so `set -u` doesn't trip scripts that only read them —
# ORG_ID is optional and normally comes from config.env.
export ORG_ID="${ORG_ID:-}"

# 2. Configuration
if [ -f "${PROJECT_ROOT}/config.env" ]; then
    source "${PROJECT_ROOT}/config.env"
else
    # Default fallback values for demo purposes
    export PROJECT_DEFAULT="${PROJECT_DEFAULT:-mitre-default}"
    export PROJECT_SECURE="${PROJECT_SECURE:-mitre-secure}"
fi

# 3. Simulation Mode Detection
if [ "${FORCE_SIMULATE:-}" = "true" ] || [ "${SIMULATE_GCP:-}" = "true" ]; then
    export SIMULATE_GCP=true
else
    export SIMULATE_GCP=false
fi

# 4. Helper Functions

# require_cmd <command> [hint] — fail fast with a clear message when a
# required external tool is missing from PATH.
require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "ERROR: required command '$1' not found in PATH${2:+ ($2)}" >&2
        exit 1
    fi
}

# gcloud is needed by nearly every script in real (non-simulation) mode,
# so check for it once here. Simulation mode mocks gcloud/gsutil and
# needs no real tools. Other tools (gsutil, bq, ssh-keygen, curl) are
# checked lazily where they are used (see run_gsutil below and the
# require_cmd calls in the scripts that call them directly).
if [ "$SIMULATE_GCP" != "true" ]; then
    require_cmd gcloud "install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install"
fi

run_gcloud() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo -e "\033[34m[MOCK gcloud]\033[0m $*"
        generate_mock_audit_log "gcloud" "$@"
        return 0
    else
        gcloud "$@"
    fi
}

run_gsutil() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo -e "\033[34m[MOCK gsutil]\033[0m $*"
        generate_mock_audit_log "gsutil" "$@"
        return 0
    else
        require_cmd gsutil "install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install"
        gsutil "$@"
    fi
}

# Resolve the default project once, here, so the
# `${PROJECT_SECURE:-$(run_gcloud config get-value project)}` idiom used
# by the mapping scripts never has to run a failing command substitution
# under `set -e` (which would abort the script with no message). In
# simulation mode the mock answers; in real mode a missing project is a
# clear error, not a silent abort.
if [ -z "${PROJECT_SECURE:-}" ]; then
    PROJECT_SECURE=$(run_gcloud config get-value project 2>/dev/null) || true
    if [ -z "${PROJECT_SECURE}" ]; then
        echo "ERROR: no GCP project configured: set PROJECT_SECURE in config.env or run 'gcloud config set project <project-id>'." >&2
        exit 1
    fi
    export PROJECT_SECURE
fi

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
    local project_id="${1:?get_project_number requires a project ID}"
    if [ "$SIMULATE_GCP" = "true" ]; then
        echo "1234567890"
        return 0
    fi
    # Fail fast: never proceed with a fake project number. Under
    # `set -e`, a failure here aborts the calling script; callers
    # that tolerate failure must handle the exit status explicitly.
    gcloud projects describe "${project_id}" --format="get(projectNumber)" 2>/dev/null \
        || { echo "ERROR: cannot resolve project number for '${project_id}' (does the project exist, and do you have permission to describe it?)" >&2; return 1; }
}
