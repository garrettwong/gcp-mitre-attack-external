#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1680 - Local Storage Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may enumerate local drives, disks, and/or volumes and their attributes like total or free space and volume serial number.
# In a cloud context, this includes gathering attributes of Persistent Disks and Snapshots via APIs/CLI,
# or enumerating devices from within a compromised instance.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1680 (Local Storage Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/compute.disableSerialPortAccess not found or error."

# 2. Detection / Security Command Center (SCC)
# In a real environment, we'd query for findings. 
# Here we just show how it would be done if ORG_ID was set.
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: LOCAL STORAGE DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.compute.v1.Disks.List\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1680 - Local Storage Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary disk to discover..."
DISK_NAME="ttp-sim-t1680-$(date +%s)"
# Dynamically detect a valid zone or default to us-east1-b
ZONE=$(run_gcloud compute disks list --project "${PROJECT_ID}" --limit 1 --format="value(zone.basename())") || true
ZONE="${ZONE:-us-east1-b}"

echo "[*] Using zone: ${ZONE}"

if run_gcloud compute disks create "${DISK_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}" --size=10GB --quiet; then
    CREATED_DISK=true
else
    echo "[!] Failed to create disk, proceeding with existing resources."
    CREATED_DISK=false
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Local Storage Discovery (Cloud Level)..."

echo "Listing all disks in the project..."
run_gcloud compute disks list --project "${PROJECT_ID}" --limit 10 --quiet

if [ "$CREATED_DISK" = true ]; then
    echo "Describing specific disk details..."
    run_gcloud compute disks describe "${DISK_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}" --quiet
else
    echo "[!] Skipping describe of temporary disk as it was not created."
fi

echo "Listing snapshots (often containing disk data)..."
run_gcloud compute snapshots list --project "${PROJECT_ID}" --limit 10 --quiet

# Note: OS-level discovery (lsblk, df -h) would require running commands inside a VM.
# For this script, we focus on the Cloud API/CLI level of discovery which is highly relevant in GCP.

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent Disk activity events (Activity Logs)..."
run_gcloud logging read "protoPayload.methodName:(\"v1.Disks.Insert\" OR \"v1.Disks.Delete\") AND protoPayload.resourceName:\"projects/${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.resourceName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
if [ "$CREATED_DISK" = true ]; then
    echo "[*] TEARDOWN: Removing temporary resource..."
    run_gcloud compute disks delete "${DISK_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}"
fi

echo ""
echo "[+] T1680 Simulation and Coverage mapping complete."
