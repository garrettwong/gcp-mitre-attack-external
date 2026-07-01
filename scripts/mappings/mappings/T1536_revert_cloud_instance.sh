#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Active Simulation Script
# Technique: T1536 - Revert Cloud Instance
# Tactics: stealth
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may revert changes made to a cloud instance after they have 
# performed malicious activities in attempt to evade detection and remove 
# evidence of their presence. In GCP, this is simulated by replacing the 
# boot disk of an instance with a disk created from a previous snapshot.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
RANDOM_ID=$(echo $RANDOM | md5 | head -c 6)
INSTANCE_NAME="mitre-revert-test-${RANDOM_ID}"
SNAPSHOT_NAME="mitre-snap-${RANDOM_ID}"
NEW_DISK_NAME="mitre-disk-revert-${RANDOM_ID}"
NETWORK_NAME="mitre-net-revert-${RANDOM_ID}"
ZONE="us-east1-b"
REGION="us-east1"

echo "====================================================================="
echo "Active Simulation for T1536 (Revert Cloud Instance)..."
echo "Tactics: stealth"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute disks delete "${NEW_DISK_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute snapshots delete "${SNAPSHOT_NAME}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute networks subnets delete "${NETWORK_NAME}-subnet" --region="${REGION}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" --quiet || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating a temporary network and subnet..."
run_gcloud compute networks create "${NETWORK_NAME}" --project="${PROJECT_ID}" --subnet-mode=custom
run_gcloud compute networks subnets create "${NETWORK_NAME}-subnet" \
    --network="${NETWORK_NAME}" \
    --range="10.10.0.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}"

echo "[*] Phase 0: Setup - Creating a temporary Shielded Compute Instance..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${NETWORK_NAME}-subnet" \
    --no-address \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring

echo "[*] Phase 0: Setup - Creating a snapshot of the boot disk..."
# Get the boot disk name
BOOT_DISK_NAME=$(run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --format="value(disks[0].source)" | awk -F/ '{print $NF}')

run_gcloud compute disks snapshot "${BOOT_DISK_NAME}" \
    --snapshot-names="${SNAPSHOT_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --storage-location="${REGION}"

# 1. Execution (The Revert Simulation)
echo "[*] Phase 1: Execution - Reverting the cloud instance by replacing its boot disk..."

echo "[*] Stopping the instance..."
run_gcloud compute instances stop "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}"

echo "[*] Detaching the current boot disk..."
run_gcloud compute instances detach-disk "${INSTANCE_NAME}" --disk="${BOOT_DISK_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}"

echo "[*] Creating a new disk from the snapshot..."
run_gcloud compute disks create "${NEW_DISK_NAME}" \
    --source-snapshot="${SNAPSHOT_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}"

echo "[*] Attaching the new disk as the boot disk..."
run_gcloud compute instances attach-disk "${INSTANCE_NAME}" \
    --disk="${NEW_DISK_NAME}" \
    --boot \
    --zone="${ZONE}" --project="${PROJECT_ID}"

echo "[*] Starting the instance again..."
run_gcloud compute instances start "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}"

echo "[+] Revert simulation execution complete."

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
sleep 15

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for revert-related events..."
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND \
(protoPayload.methodName=\"v1.compute.instances.detachDisk\" OR \
 protoPayload.methodName=\"v1.compute.instances.attachDisk\") AND \
 protoPayload.resourceName:\"${INSTANCE_NAME}\""

echo "[*] Querying Cloud Logging..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=2

echo "[+] Active simulation validation complete."
