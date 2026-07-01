#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578.004 - Revert Cloud Instance
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may revert changes made to a cloud instance after they have performed 
# malicious activities in attempt to evade detection and remove evidence of their presence. 
# In GCP, this is often achieved by replacing the boot disk with one created from a previous snapshot.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1578-004-$(date +%s)"
SNAPSHOT_NAME="${INSTANCE_NAME}-snap"
NEW_DISK_NAME="${INSTANCE_NAME}-restored"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578.004 (Revert Cloud Instance)..."
echo "Tactics: defense-impairment"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"v1.compute.instances.attachDisk\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578.004 - Revert Cloud Instance"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a base instance and snapshot..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance."; exit 1; }

BOOT_DISK=$(run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --format="value(disks[0].source.basename())")

echo "[*] SETUP: Creating snapshot of boot disk: ${BOOT_DISK}"
run_gcloud compute disks snapshot "${BOOT_DISK}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --storage-location "us-east1" \
    --snapshot-names "${SNAPSHOT_NAME}" --quiet || { echo "Failed to create snapshot."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Reverting instance by swapping boot disk..."

echo "[1/5] Stopping instance..."
run_gcloud compute instances stop "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo "[2/5] Detaching old boot disk: ${BOOT_DISK}"
run_gcloud compute instances detach-disk "${INSTANCE_NAME}" --disk "${BOOT_DISK}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo "[3/5] Creating new disk from snapshot: ${SNAPSHOT_NAME}"
run_gcloud compute disks create "${NEW_DISK_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --source-snapshot "${SNAPSHOT_NAME}" --quiet

echo "[4/5] Attaching restored disk as boot disk..."
run_gcloud compute instances attach-disk "${INSTANCE_NAME}" \
    --disk "${NEW_DISK_NAME}" \
    --boot \
    --zone "${ZONE}" \
    --project "${PROJECT_ID}" --quiet

echo "[5/5] Starting instance..."
run_gcloud compute instances start "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Checking telemetry for revert activities..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "Checking logs for detachDisk..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.detachDisk\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "Checking logs for disks.insert (from snapshot)..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.disks.insert\" AND protoPayload.request.sourceSnapshot:\"${SNAPSHOT_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "Checking logs for attachDisk (restored disk)..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.attachDisk\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet
run_gcloud compute disks delete "${BOOT_DISK}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet
run_gcloud compute disks delete "${NEW_DISK_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet
run_gcloud compute snapshots delete "${SNAPSHOT_NAME}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1578.004 Simulation and Coverage mapping complete."
