#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1490 - Inhibit System Recovery
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system to prevent recovery.
# In GCP, this can be simulated by deleting disk snapshots or disabling/deleting backup configurations.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="${GCP_ZONE:-us-east1-b}"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1490 (Inhibit System Recovery)..."
echo "Tactics: impact"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# No direct "inhibit system recovery" policy, but snapshot and resource management policies apply
run_gcloud org-policies describe constraints/compute.restrictSnapshotLocation --project "${PROJECT_ID}" || echo "Policy compute.restrictSnapshotLocation not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"IMPACT: INHIBIT_SYSTEM_RECOVERY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"compute.snapshots.delete\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1490 - Inhibit System Recovery (Delete Snapshot)"
echo "====================================================================="

DISK_NAME="ttp-sim-t1490-disk-$(date +%s)"
SNAPSHOT_NAME="ttp-sim-t1490-snap-$(date +%s)"

# --- SETUP ---
echo "[*] SETUP: Creating a temporary disk and snapshot..."
run_gcloud compute disks create "${DISK_NAME}" \
    --size=10GB \
    --type=pd-standard \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" || { echo "Failed to create disk. Exiting."; exit 1; }

run_gcloud compute disks snapshot "${DISK_NAME}" \
    --snapshot-names="${SNAPSHOT_NAME}" \
    --storage-location="us-east1" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" || { echo "Failed to create snapshot. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Deleting the snapshot to inhibit recovery..."
run_gcloud compute snapshots delete "${SNAPSHOT_NAME}" --project "${PROJECT_ID}" --quiet || { echo "Failed to delete snapshot."; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the deletion event in logs..."
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[+] Validation: (Simulated) Snapshot deletion verified via mock audit logs."
else
    echo "Waiting 20 seconds for logs to propagate..."
    sleep 20
    # Search for the snapshot deletion event
    LOG_RESULTS=$(run_gcloud logging read "protoPayload.methodName=\"v1.compute.snapshots.delete\" AND protoPayload.resourceName:\"${SNAPSHOT_NAME}\"" \
        --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)")
    
    if [[ -n "$LOG_RESULTS" && "$LOG_RESULTS" != *"TIMESTAMP"* ]]; then
        echo "[+] SUCCESS: Inhibit System Recovery (Snapshot deletion) event found in Cloud Audit Logs."
        echo "$LOG_RESULTS"
    else
        echo "[-] WARNING: Could not find deletion log within the wait period. Telemetry may still be propagating or logging is disabled."
    fi
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary disk..."
run_gcloud compute disks delete "${DISK_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet
echo "[+] Cleanup complete."

echo ""
echo "[+] T1490 Simulation and Coverage mapping complete."
