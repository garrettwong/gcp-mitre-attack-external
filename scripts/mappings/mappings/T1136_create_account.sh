#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1136 - Create Account
# Tactics: persistence
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may create an account to maintain access to victim systems.
# This script simulates T1136.001 (Local Account) by creating a local user on a GCP VM.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1136-$(date +%s)"
NEW_USER="ttp-attacker-user"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1136 (Create Account)..."
echo "Tactics: persistence"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableInstanceAccessControlByEmail --project ${PROJECT_ID} || echo "Policy not found or error."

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
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1136.001 - Local Account Creation"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Compute Instance..."
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --metadata="block-project-ssh-keys=true" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a local user account via startup-script..."
# Using metadata startup-script to create a user is a reliable way to simulate T1136.001
# without needing SSH connectivity from the runner.
run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" \
    --metadata="startup-script=#! /bin/bash
useradd -m -s /bin/bash ${NEW_USER}
echo '${NEW_USER}:Password123!' | chpasswd
" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the account creation intent and telemetry..."
# Since the instance is isolated, we'll verify the metadata was set and check logs.
echo "Verifying metadata update..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" --project "${PROJECT_ID}" --format="json(metadata.items)" | grep -q "${NEW_USER}"; then
    echo "[+] SUCCESS: Startup script with user creation command was applied to the instance."
else
    echo "[-] FAILURE: Metadata was not updated correctly."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for setMetadata events..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.setMetadata\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1136 Simulation and Coverage mapping complete."
