#!/usr/bin/env bash

source "$(dirname "$0")/../common.sh"
# Test environment
echo "Checking for run_gcloud..."
if command -v run_gcloud >/dev/null 2>&1; then
    echo "[+] run_gcloud found"
else
    echo "[-] run_gcloud not found (is common.sh sourced?)"
fi
echo "Checking for PROJECT_ID..."
# PROJECT_ID is not set by common.sh; report it as unset instead of
# tripping `set -u`.
echo "PROJECT_ID: ${PROJECT_ID:-<unset>}"
