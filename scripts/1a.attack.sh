#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number ${PROJECT_ID})
run_gcloud config set project $PROJECT_ID

run_gcloud auth activate-service-account --key-file key.json
run_gcloud auth list
run_gcloud projects get-iam-policy $PROJECT_ID