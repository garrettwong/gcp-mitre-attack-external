#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578.001 - Modify Cloud Compute Infrastructure: Create Snapshot
# Tactics: defense-impairment, persistence
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may create a snapshot or data backup within a cloud account to evade defenses. 
# A snapshot is a point-in-time copy of an existing cloud compute component such as a virtual machine (VM) 
# or storage disk. Snapshots can be used for data exfiltration or to maintain a persistent state of a compromised system.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="${GCP_ZONE:-us-east1-b}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578.001 (Create Snapshot)..."
echo "Tactics: defense-impairment, persistence"
echo "Project ID: ${PROJECT_ID}"
echo "Zone: ${ZONE}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Snapshots themselves don't have a direct "disable snapshots" policy usually, 
# but there are policies around snapshot settings or data residency.
run_gcloud org-policies describe constraints/compute.restrictSnapshotLocation --project ${PROJECT_ID} || echo "Policy compute.restrictSnapshotLocation not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"EXFILTRATION: DISK_SNAPSHOT_CREATED\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.disks.createSnapshot\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578.001 - Create Snapshot"
echo "====================================================================="

# --- SETUP ---
DISK_NAME="ttp-sim-t1578-001-disk-$(date +%s)"
SNAPSHOT_NAME="ttp-sim-t1578-001-snap-$(date +%s)"

echo "[*] SETUP: Creating a temporary disk for simulation: ${DISK_NAME}"
run_gcloud compute disks create "${DISK_NAME}" \
    --size=10GB \
    --type=pd-standard \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a snapshot of the disk..."
run_gcloud compute disks snapshot "${DISK_NAME}" \
    --snapshot-names="${SNAPSHOT_NAME}" \
    --storage-location="us-east1" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the snapshot exists..."
run_gcloud compute snapshots describe "${SNAPSHOT_NAME}" --project "${PROJECT_ID}"

echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for recent createSnapshot events..."
run_gcloud logging read "protoPayload.methodName:\"compute.disks.createSnapshot\" AND \"${SNAPSHOT_NAME}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary snapshot and disk..."
run_gcloud compute snapshots delete "${SNAPSHOT_NAME}" --project "${PROJECT_ID}" --quiet
run_gcloud compute disks delete "${DISK_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1578.001 Simulation and Coverage mapping complete."
