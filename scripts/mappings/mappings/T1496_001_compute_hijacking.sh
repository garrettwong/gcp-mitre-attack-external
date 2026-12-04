#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1496.001 - Compute Hijacking
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may leverage the compute resources of co-opted systems to complete resource-intensive tasks, 
# which may impact system and/or hosted service availability. 
# This script simulates T1496.001 by creating a VM and running a CPU-intensive background process.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1496-001-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1496.001 (Compute Hijacking)..."
echo "Tactics: impact"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Check for policies that might restrict resource usage or unauthorized instance creation
run_gcloud org-policies describe constraints/compute.disableInstanceAccessControlByEmail --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"RESOURCE_USAGE: COMPUTE_HIJACKING\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1496.001 - Compute Hijacking"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Compute Instance..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating hijacking via CPU-intensive startup-script..."
# Create a temporary startup script file
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/startup_script.XXXXXXXX.sh)
cat <<EOF > "${STARTUP_SCRIPT}"
#! /bin/bash
# Simulate resource hijacking (e.g., crypto mining)
while true; do :; done &
EOF

run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying simulation intent and telemetry..."
echo "Verifying metadata update..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" --project "${PROJECT_ID}" --format="json(metadata.items)" | grep -q "while true; do :; done"; then
    echo "[+] SUCCESS: Startup script simulating compute hijacking was applied."
else
    echo "[-] FAILURE: Metadata was not updated correctly."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for setMetadata and instance activity..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.setMetadata\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary instance and files..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "[+] T1496.001 Simulation and Coverage mapping complete."
