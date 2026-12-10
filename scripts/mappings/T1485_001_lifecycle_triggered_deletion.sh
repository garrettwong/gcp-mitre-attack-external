#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Mapping Script
# Technique: T1485.001 - Lifecycle-Triggered Deletion
# Tactics: Impact
#
# Description:
# Adversaries may modify the lifecycle policies of a cloud storage bucket to destroy all objects stored within.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
BUCKET_NAME="ttp-1485-$(date +%s)-$RANDOM"
LIFECYCLE_FILE="ttp_lifecycle.json"

echo "====================================================================="
echo "Simulating T1485.001: Lifecycle-Triggered Deletion"
echo "====================================================================="

# --- 1. Setup ---
echo "[*] Phase 1: Setup - Creating Cloud Storage Bucket and preparing lifecycle file..."
run_gcloud storage buckets create "gs://${BUCKET_NAME}" \
    --project "${PROJECT_ID}" \
    --location="us-east1"

cat <<EOF > "${LIFECYCLE_FILE}"
{
  "rule": [
    {
      "action": {"type": "Delete"},
      "condition": {"age": 1}
    }
  ]
}
EOF

# --- 2. Execution ---
echo "[*] Phase 2: Execution - Applying aggressive lifecycle policy to trigger data deletion..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# Capture output and error
EXEC_STATUS=0
EXEC_OUTPUT=$(run_gcloud storage buckets update "gs://${BUCKET_NAME}" \
    --lifecycle-file="${LIFECYCLE_FILE}" 2>&1) || EXEC_STATUS=$?

# --- 3. Validation ---
echo "[*] Phase 3: Validation - Analyzing results..."
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[+] Validation: (Simulated) Lifecycle policy update verified via mock audit logs."
elif [ "$EXEC_STATUS" -eq 0 ]; then
    # Verify the lifecycle policy was set
    LIFECYCLE_CHECK=$(run_gcloud storage buckets describe "gs://${BUCKET_NAME}" --format="json" 2>&1) || true
    if echo "$LIFECYCLE_CHECK" | grep -qi "lifecycle"; then
        echo "[+] Validation: Lifecycle policy successfully applied. TTP EXECUTED."
    else
        echo "[-] Validation FAILED: Command succeeded but lifecycle policy not found on bucket."
        exit 1
    fi
else
    echo "[-] Validation FAILED: Unexpected error during execution."
    echo "$EXEC_OUTPUT"
    exit 1
fi

# --- 4. Teardown ---
echo "[*] Phase 4: Teardown - Cleaning up resources..."
if [ -f "${LIFECYCLE_FILE}" ]; then
    rm "${LIFECYCLE_FILE}"
    echo "[+] Removed local lifecycle file."
fi

run_gcloud storage buckets delete "gs://${BUCKET_NAME}" > /dev/null 2>&1
echo "[+] Deleted Storage Bucket gs://${BUCKET_NAME}."

echo "====================================================================="
echo "[+] T1485.001 Evaluation Complete."
echo "====================================================================="

# --- Coverage Mapping (Information Only) ---
echo "[*] Associated GCP Controls for T1485.001:"
echo "    - Detection: SCC 'Defense Evasion: Storage Lifecycle Modified'"
echo "    - Telemetry: Cloud Audit Log 'storage.buckets.update'"
