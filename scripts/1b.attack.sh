#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

# Scenario 1b (secure project) — the same attack against the hardened
# project. 1b._secure.sh enforced constraints/iam.disableServiceAccountKeyCreation
# and constraints/iam.automaticIamGrantsForDefaultServiceAccounts.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
export MITRE_TECHNIQUE="T1098.001"
run_gcloud config set project "$PROJECT_ID"
SERVICE_ACCOUNT_EMAIL="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

# The attacker tries to mint a long-lived key for the default service account.
expect_blocked "create service account key (constraints/iam.disableServiceAccountKeyCreation)" \
    run_gcloud iam service-accounts keys create key2.json --iam-account "$SERVICE_ACCOUNT_EMAIL"

# No key could be created, so there is nothing to authenticate with.
export MITRE_TECHNIQUE="T1078.004"
expect_blocked "authenticate with a service account key" \
    run_gcloud auth activate-service-account --key-file key2.json

finish_controls
