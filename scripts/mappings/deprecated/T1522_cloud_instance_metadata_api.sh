#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1522 - Cloud Instance Metadata API (Deprecated in favor of T1552.005)
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to access the Cloud Instance Metadata API to collect credentials and other sensitive data.
# Note: T1522 is often mapped to T1552.005 in newer versions of ATT&CK.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set."
  exit 1
fi

echo "⭐ ====================================================================="
echo "⭐ Evaluating GCP Coverage for T1522 (Cloud Instance Metadata API)..."
echo "⭐ Tactics: credential-access"
echo "⭐ Project ID: ${PROJECT_ID}"
echo "⭐ ====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="category=\"CREDENTIAL_ACCESS: INSTANCE_METADATA_API_ACCESS\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "protoPayload.methodName=\"google.compute.v1.Instances.Insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "⭐ ====================================================================="
echo "⭐ ACTIVE SIMULATION: T1522 - Cloud Instance Metadata API Access"
echo "⭐ ====================================================================="

# --- SETUP ---
INSTANCE_NAME="ttp-sim-t1522-$(date +%s)"
ZONE="us-east1-b"

# Identify a network to use
NETWORK=$(run_gcloud compute networks list --limit 1 --format="value(name)" --project "${PROJECT_ID}") || true
if [ -z "${NETWORK}" ]; then
    echo "[!] No networks found. Attempting to use 'default'."
    NETWORK="default"
fi

SUBNET=$(run_gcloud compute networks subnets list --network="${NETWORK}" --regions="us-east1" --limit 1 --format="value(name)" --project "${PROJECT_ID}") || true

echo "[*] SETUP: Creating a temporary VM to simulate Metadata API access: ${INSTANCE_NAME}"
echo "[*] Using network: ${NETWORK}, subnet: ${SUBNET}"

# Create the startup script file
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/startup_script_t1522.XXXXXXXX.sh)
# This script specifically targets the GCP Metadata server to retrieve the default token.
cat <<EOF > "${STARTUP_SCRIPT}"
#!/bin/bash
echo "--- Starting TTP Simulation T1522 ---"
# Attempt to retrieve the default service account token
# The Header "Metadata-Flavor: Google" is MANDATORY for GCP Metadata API
curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token > /tmp/token.json

if [ -s /tmp/token.json ]; then
  echo "SUCCESS: Retrieved service account token from Metadata API."
else
  echo "FAILURE: Could not retrieve token."
fi

# Attempt to retrieve instance attributes
curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true > /tmp/attributes.json
echo "Simulation complete."
EOF

run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --network="${NETWORK}" \
    $( [ -n "${SUBNET}" ] && echo "--subnet=${SUBNET}" ) \
    --no-address \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" \
    --project "${PROJECT_ID}" \
    --scopes="https://www.googleapis.com/auth/cloud-platform" \
    --quiet

# --- EXECUTION & VALIDATION ---
echo "[*] EXECUTION: Waiting for instance to start and run startup script..."
MAX_RETRIES=15
RETRY_COUNT=0
SIM_SUCCESS=false

while [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ]; do
    echo "Checking serial port output (Attempt $((RETRY_COUNT+1))/$MAX_RETRIES)..."
    OUTPUT=$(run_gcloud compute instances get-serial-port-output "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" 2>/dev/null) || true
    
    if echo "$OUTPUT" | grep -q "Simulation complete."; then
        echo "[+] Simulation finished on instance."
        if echo "$OUTPUT" | grep -q "SUCCESS: Retrieved service account token"; then
            echo "[+] VALIDATION: Successfully verified Metadata API access from serial logs."
            SIM_SUCCESS=true
        else
            echo "[-] VALIDATION: Metadata API access failed."
        fi
        break
    fi
    
    RETRY_COUNT=$((RETRY_COUNT+1))
    sim_sleep 20
done

if [ "$SIM_SUCCESS" = false ]; then
    echo "[-] Simulation timed out or failed to verify."
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary VM and local script..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "⭐ [+] T1522 Simulation and Coverage mapping complete."
