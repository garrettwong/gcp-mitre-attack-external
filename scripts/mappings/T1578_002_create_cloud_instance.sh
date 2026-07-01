#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1578.002 - Create Cloud Instance
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may create a new instance or virtual machine (VM) within the compute service 
# of a cloud account to evade defenses. Creating a new instance may allow an adversary 
# to bypass firewall rules or other security controls.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1578-002-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1578.002 (Create Cloud Instance)..."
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
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1578.002 - Create Cloud Instance"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: No additional setup required."

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a new Compute Instance: ${INSTANCE_NAME}"
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying instance existence and telemetry..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" &> /dev/null; then
    echo "[+] SUCCESS: Instance ${INSTANCE_NAME} was successfully created."
else
    echo "[-] FAILURE: Instance ${INSTANCE_NAME} was not found."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.Insert activity..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.insert\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1578.002 Simulation and Coverage mapping complete."
