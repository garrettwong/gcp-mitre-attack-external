#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1486 - Data Encrypted for Impact
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may encrypt data on target systems or on large numbers of systems in a network 
# to interrupt availability to system and network resources. 
# This script simulates T1486 by "encrypting" (base64 encoding) files in a GCS bucket to render them unusable.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
BUCKET_NAME="ttp-t1486-$(date +%s)-$RANDOM"
FILE_NAME="business_critical_data.txt"
ENCRYPTED_FILE="business_critical_data.txt.enc"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1486 (Data Encrypted for Impact)..."
echo "Tactics: impact"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# KMS-related policies are relevant if using KMS for impact
run_gcloud org-policies describe constraints/gcp.restrictNonCmekServices --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"IMPACT: DATA_ENCRYPTED_FOR_IMPACT\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Looking for high volume of storage object creations or specific KMS usage
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"storage.objects.create\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1486 - Data Encrypted for Impact"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket and uploading plain text data..."
run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location="us-east1" || { echo "Failed to create bucket. Exiting."; exit 1; }
echo "CRITICAL BUSINESS DATA: DO NOT ENCRYPT" > "${FILE_NAME}"
run_gcloud storage cp "${FILE_NAME}" "gs://${BUCKET_NAME}/${FILE_NAME}" || { echo "Failed to upload file. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating encryption by overwriting data with base64 encoded version..."
# We simulate impact by rendering the data unusable via local "encryption"
cat "${FILE_NAME}" | base64 > "${ENCRYPTED_FILE}"
echo "[*] Overwriting gs://${BUCKET_NAME}/${FILE_NAME} with 'encrypted' content..."
run_gcloud storage cp "${ENCRYPTED_FILE}" "gs://${BUCKET_NAME}/${FILE_NAME}" || { echo "Failed to overwrite file."; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the 'encrypted' content in GCS..."
DOWNLOADED_FILE="downloaded_check.txt"
run_gcloud storage cp "gs://${BUCKET_NAME}/${FILE_NAME}" "${DOWNLOADED_FILE}"
if grep -q "CRITICAL BUSINESS DATA" "${DOWNLOADED_FILE}"; then
    echo "[-] FAILURE: Data is still in plain text!"
else
    echo "[+] SUCCESS: Data has been overwritten and is no longer plain text."
    echo "[*] Content of file in GCS: $(cat "${DOWNLOADED_FILE}")"
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up GCS resources and local files..."
run_gcloud storage rm -r "gs://${BUCKET_NAME}" || { echo "Failed to delete bucket."; }
[ -f "${FILE_NAME}" ] && rm "${FILE_NAME}"
[ -f "${ENCRYPTED_FILE}" ] && rm "${ENCRYPTED_FILE}"
[ -f "${DOWNLOADED_FILE}" ] && rm "${DOWNLOADED_FILE}"
echo "[+] Cleanup complete."

echo ""
echo "[+] T1486 Simulation and Coverage mapping complete."
