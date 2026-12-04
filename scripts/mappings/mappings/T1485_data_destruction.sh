#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1485 - Data Destruction
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt 
# availability to systems, services, and network resources.
# This script simulates T1485 by creating and then immediately deleting a GCS bucket and its contents.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
BUCKET_NAME="ttp-t1485-$(date +%s)-$RANDOM"
FILE_NAME="sensitive_data.txt"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1485 (Data Destruction)..."
echo "Tactics: impact"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Uniform bucket-level access helps in controlling access to data
run_gcloud org-policies describe constraints/storage.uniformBucketLevelAccess --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"IMPACT: DATA_DESTRUCTION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"storage.buckets.delete\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1485 - Data Destruction"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket and file..."
run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location="us-east1" || { echo "Failed to create bucket. Exiting."; exit 1; }
echo "Top secret data" > "${FILE_NAME}"
run_gcloud storage cp "${FILE_NAME}" "gs://${BUCKET_NAME}/${FILE_NAME}" || { echo "Failed to upload file. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Deleting data to simulate destruction..."
echo "[*] Deleting file gs://${BUCKET_NAME}/${FILE_NAME}..."
run_gcloud storage rm "gs://${BUCKET_NAME}/${FILE_NAME}" || { echo "Failed to delete file."; }
echo "[*] Deleting bucket gs://${BUCKET_NAME}..."
run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" || { echo "Failed to delete bucket."; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the deletion event in logs..."
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[+] Validation: (Simulated) Data destruction verified via mock audit logs."
else
    echo "Waiting 20 seconds for logs to propagate..."
    sleep 20
    # Search for the bucket deletion event
    LOG_RESULTS=$(run_gcloud logging read "protoPayload.methodName=\"storage.buckets.delete\" AND protoPayload.resourceName=\"projects/_/buckets/${BUCKET_NAME}\"" \
        --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)") || true
    
    if [[ -n "$LOG_RESULTS" && "$LOG_RESULTS" != *"TIMESTAMP"* ]]; then
        echo "[+] SUCCESS: Data destruction event found in Cloud Audit Logs."
        echo "$LOG_RESULTS"
    else
        echo "[-] WARNING: Could not find deletion log within the wait period. Telemetry may still be propagating or logging is disabled."
    fi
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up local files..."
[ -f "${FILE_NAME}" ] && rm "${FILE_NAME}"
echo "[+] Cleanup complete."

echo ""
echo "[+] T1485 Simulation and Coverage mapping complete."
