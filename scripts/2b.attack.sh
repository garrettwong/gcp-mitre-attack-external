#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

# Scenario 2b (secure project) — the same SSH-key persistence attempt.
# 2b._secure.sh enforced constraints/compute.requireOsLogin, so metadata
# SSH keys are ignored and OS Login cannot be switched off.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
export MITRE_TECHNIQUE="T1098.004"
run_gcloud config set project "$PROJECT_ID"

# Scenario 1b proved no service account key exists to steal.
expect_blocked "authenticate with a service account key" \
    run_gcloud auth activate-service-account --key-file key2.json

# Even an insider with compute.projects.setCommonInstanceMetadata cannot
# turn OS Login off while the constraint is enforced.
expect_blocked "disable OS Login project-wide (constraints/compute.requireOsLogin)" \
    run_gcloud compute project-info add-metadata --metadata="enable-oslogin=FALSE"

finish_controls
