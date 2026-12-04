#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1489 - Service Stop
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may stop or disable services on a system to render those services unavailable to legitimate users. 
# In a cloud environment, this can manifest as stopping critical compute instances or managed services.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1489-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1489 (Service Stop)..."
echo "Tactics: impact"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: There isn't a direct "Service Stop" org policy, but we can check for IAM or Compute restrictions.
run_gcloud org-policies describe constraints/compute.disableGuestAttributesAccess --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"RESOURCE_MODIFICATION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.stop\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1489 - Service Stop"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Compute Instance to stop..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Stopping the Compute Instance: ${INSTANCE_NAME}"
run_gcloud compute instances stop "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" --quiet || { echo "Failed to stop instance. Exiting."; exit 1; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying instance state and telemetry..."
INSTANCE_STATUS=$(run_gcloud compute instances describe "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --format="get(status)") || true
if [ "$INSTANCE_STATUS" == "TERMINATED" ]; then
    echo "[+] SUCCESS: Instance ${INSTANCE_NAME} is in TERMINATED state (stopped)."
else
    echo "[-] FAILURE: Instance ${INSTANCE_NAME} status is ${INSTANCE_STATUS}, expected TERMINATED."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.Stop activity..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.stop\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"

echo ""
echo "[+] T1489 Simulation and Coverage mapping complete."
