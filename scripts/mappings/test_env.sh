#!/usr/bin/env bash

source "$(dirname "$0")/../common.sh"
# Test environment
echo "Checking for run_gcloud..."
which run_gcloud
echo "Checking for PROJECT_ID..."
echo "PROJECT_ID: $PROJECT_ID"
