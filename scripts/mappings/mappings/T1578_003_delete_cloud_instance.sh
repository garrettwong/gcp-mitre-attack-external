#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578.003 - Delete Cloud Instance
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may delete a cloud instance after they have performed malicious activities 
# in an attempt to evade detection and remove evidence of their presence.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1578-003-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578.003 (Delete Cloud Instance)..."
echo "Tactics: defense-impairment"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: There isn't a specific "prevent deletion" org policy, but we check related ones.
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
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.delete\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578.003 - Delete Cloud Instance"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Compute Instance: ${INSTANCE_NAME}"
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance for setup. Trying default network..."; 
    run_gcloud compute instances create "${INSTANCE_NAME}" \
        --zone="${ZONE}" \
        --machine-type="e2-micro" \
        --project "${PROJECT_ID}" \
        --shielded-secure-boot \
        --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }
    }

# --- EXECUTION ---
echo "[*] EXECUTION: Deleting the Compute Instance: ${INSTANCE_NAME}"
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying instance deletion and telemetry..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" &> /dev/null; then
    echo "[-] FAILURE: Instance ${INSTANCE_NAME} still exists."
else
    echo "[+] SUCCESS: Instance ${INSTANCE_NAME} was successfully deleted."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.Delete activity..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.delete\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Ensuring cleanup..."
# (Instance is already deleted in EXECUTION phase)

echo ""
echo "[+] T1578.003 Simulation and Coverage mapping complete."
