#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1556 - Modify Authentication Process
# Tactics: defense-impairment, persistence, credential-access
# Platform: Google Cloud Platform (GCP)
#
# Description:
# Adversaries may modify authentication mechanisms and processes to access user credentials or enable 
# otherwise unwarranted access to accounts. This simulation focuses on T1556.003 (Pluggable Authentication Modules).

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1556-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1556 (Modify Authentication Process)..."
echo "Focus: T1556.003 (Pluggable Authentication Modules - PAM)"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Disabling serial port access can prevent some authentication bypasses
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category:\"PERSISTENCE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Look for metadata changes which are often used to deploy PAM backdoors via startup scripts
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"v1.compute.instances.setMetadata\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1556 - Modify Authentication Process (PAM)"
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
echo "[*] EXECUTION: Simulating PAM modification via startup-script..."
# This script appends a comment to /etc/pam.d/common-auth to simulate an adversary 
# modifying the PAM configuration (e.g., to log passwords or add a backdoor).
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/t1556_startup_script.XXXXXXXX.sh)
cat <<EOF > "${STARTUP_SCRIPT}"
#! /bin/bash
echo "# Modified by T1556 Simulation" >> /etc/pam.d/common-auth
logger "T1556 Simulation: Modified PAM configuration in /etc/pam.d/common-auth"
EOF

run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying simulation intent and telemetry..."
echo "Verifying metadata update..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" --project "${PROJECT_ID}" --format="json(metadata.items)" | grep -q "Modified by T1556 Simulation"; then
    echo "[+] SUCCESS: Startup script simulating PAM modification was applied."
else
    echo "[-] FAILURE: Metadata was not updated correctly."
fi

echo "Waiting 30 seconds for logs and startup script to execute..."
sleep 30

echo "Checking Cloud Audit Logs for setMetadata events..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.setMetadata\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary instance and files..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "[+] T1556 Simulation and Coverage mapping complete."
