#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1552.005 - Cloud Instance Metadata API
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to access the Cloud Instance Metadata API to collect credentials and other sensitive data.
# Most cloud service providers support a Cloud Instance Metadata API which provides information about the virtual machine instance.
# GCP's Metadata server is at http://metadata.google.internal/computeMetadata/v1/.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1552.005 (Cloud Instance Metadata API)..."
echo "Tactics: credential-access"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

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
echo "====================================================================="
echo "ACTIVE SIMULATION: T1552.005 - Cloud Instance Metadata API Access"
echo "====================================================================="

# --- SETUP ---
INSTANCE_NAME="ttp-sim-t1552-005-$(date +%s)"
ZONE="us-east1-b"
# Identify a network to use since 'default' may not exist
NETWORK=$(run_gcloud compute networks list --limit 1 --format="value(name)" --project "${PROJECT_ID}")
SUBNET=$(run_gcloud compute networks subnets list --network="${NETWORK}" --regions="us-east1" --limit 1 --format="value(name)" --project "${PROJECT_ID}")

echo "[*] SETUP: Creating a temporary VM to simulate Metadata API access: ${INSTANCE_NAME}"
echo "[*] Using network: ${NETWORK}, subnet: ${SUBNET}"

# Create the startup script file
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/startup_script_t1552_005.XXXXXXXX.sh)
cat <<EOF > "${STARTUP_SCRIPT}"
#!/bin/bash
echo "--- Starting TTP Simulation T1552.005 ---"
# Attempt to retrieve the default service account token
curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token > /tmp/token.json
if [ -s /tmp/token.json ]; then
  echo "SUCCESS: Retrieved service account token from Metadata API."
else
  echo "FAILURE: Could not retrieve token."
fi

# Attempt to retrieve other sensitive metadata
curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true > /tmp/attributes.json
echo "Simulation complete."
EOF

run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --no-address \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" \
    --project "${PROJECT_ID}" \
    --scopes="https://www.googleapis.com/auth/cloud-platform" \
    --quiet

# --- EXECUTION ---
echo "[*] EXECUTION: Waiting for instance to start and run startup script..."
MAX_RETRIES=20
RETRY_COUNT=0
while [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ]; do
    echo "Checking serial port output (Attempt $((RETRY_COUNT+1))/$MAX_RETRIES)..."
    OUTPUT=$(run_gcloud compute instances get-serial-port-output "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" 2>/dev/null) || true
    if echo "$OUTPUT" | grep -q "Simulation complete."; then
        echo "[+] Simulation finished on instance."
        echo "$OUTPUT" | grep -E "TTP Simulation|SUCCESS: Retrieved service account token"
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    sleep 20
done

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary VM and local script..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "[+] T1552.005 Simulation and Coverage mapping complete."
