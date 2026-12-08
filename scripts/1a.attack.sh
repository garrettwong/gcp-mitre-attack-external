#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

# Scenario 1a (default project) — T1078.004 Valid Accounts: Cloud Accounts
# via a leaked service account key (T1552.001). 1a_default.sh created
# key.json for the Compute Engine default service account, which holds
# roles/editor by default (automatic IAM grants).

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
export MITRE_TECHNIQUE="T1078.004"
run_gcloud config set project "$PROJECT_ID"

if [ ! -f key.json ]; then
    echo "[-] key.json not found in $(pwd): run 1a_default.sh first to create the service account key." >&2
    exit 1
fi

# authenticate with the leaked key and enumerate the IAM policy
expect_allowed "authenticate with leaked service account key" \
    run_gcloud auth activate-service-account --key-file key.json
run_gcloud auth list
expect_allowed "read project IAM policy with the default service account (roles/editor)" \
    run_gcloud projects get-iam-policy "$PROJECT_ID"

finish_controls
