#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578.005 - Modify Cloud Compute Configurations
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may modify settings that directly affect the size, locations, and resources 
# available to cloud compute infrastructure in order to evade defenses. These settings 
# may include service quotas, instance templates, or other configurations that impact 
# the behavior of compute resources.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1578-005-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578.005 (Modify Cloud Compute Configurations)..."
echo "Tactics: defense-impairment"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project "${PROJECT_ID}" || echo "Policy compute.disableSerialPortAccess not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DEFENSE_EVASION: COMPUTE_INSTANCE_MODIFIED\"" \
    --limit=5 || echo "No matching findings or error querying SCC."
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"v1.compute.instances.setMetadata\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578.005 - Modify Cloud Compute Configurations"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary instance for simulation: ${INSTANCE_NAME}"
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying compute configuration (Enabling serial port access)..."
run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --metadata serial-port-enable=true \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying metadata change and telemetry..."
METADATA_VALUE=$(run_gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" \
    --format="json" | jq -r '.metadata.items[] | select(.key=="serial-port-enable") | .value') || true

if [ "${METADATA_VALUE}" == "true" ]; then
    echo "[+] SUCCESS: Metadata 'serial-port-enable' was set to 'true'."
else
    echo "[-] FAILURE: Metadata 'serial-port-enable' was not set correctly. Found: ${METADATA_VALUE}"
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.SetMetadata activity..."
run_gcloud logging read "protoPayload.methodName:\"v1.compute.instances.setMetadata\" AND protoPayload.resourceName:\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"

echo ""
echo "[+] T1578.005 Simulation and Coverage mapping complete."
