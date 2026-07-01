#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578 - Modify Cloud Compute Infrastructure
# Tactics: Defense Evasion
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may attempt to modify a cloud account's compute service infrastructure 
# to evade defenses. A modification to the compute service infrastructure can include 
# the creation, deletion, or modification of snapshots, instances, and other compute 
# resources.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1578-$(date +%s)"
# Try to find a network or default to 'default'
NETWORK=$(run_gcloud compute networks list --project "${PROJECT_ID}" --limit 1 --format="value(name)")
SUBNET=$(run_gcloud compute networks subnets list --project "${PROJECT_ID}" --network="${NETWORK}" --limit 1 --format="value(name)")

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578 (Modify Cloud Compute Infrastructure)..."
echo "Tactics: Defense Evasion"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DEFENSE_EVASION: COMPUTE_ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.setMetadata\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578 - Modify Cloud Compute Infrastructure (Metadata Modification)"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary instance to modify..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying instance metadata (Simulating defense impairment/evasion)..."
run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --metadata="ttp-sim-evasion=active" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" || { echo "Failed to add metadata."; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying metadata modification..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --format="value(metadata.items)" | grep -q "ttp-sim-evasion"; then
    echo "[+] SUCCESS: Instance metadata was successfully modified."
else
    echo "[-] FAILURE: Instance metadata modification not found."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for setMetadata activity..."
run_gcloud logging read "protoPayload.methodName:\"setMetadata\" AND protoPayload.resourceName:\"instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1578 Simulation and Coverage mapping complete."
