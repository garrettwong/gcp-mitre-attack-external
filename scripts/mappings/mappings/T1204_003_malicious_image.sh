#!/usr/bin/env bash
# MITRE ATT&CK Mapping Script
# Technique: T1204.003 - Malicious Image
# Tactics: execution
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may rely on a user running a malicious image to facilitate execution. 
# In GCP, this involves a user or automated process launching a Compute Engine instance 
# from a malicious or untrusted disk image.

# Fallback for run_gcloud if common.sh is missing

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1204.003 (Malicious Image)..."
echo "Tactics: execution"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Example policy: Trusted Images
run_gcloud org-policies describe constraints/compute.trustedImageProjects --project "${PROJECT_ID}" || echo "Policy compute.trustedImageProjects not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXECUTION: MALICIOUS_IMAGE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.compute.v1.Instances.Insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1204.003 - Malicious Image Execution"
echo "====================================================================="

# --- SETUP ---
INSTANCE_NAME="ttp-sim-t1204-003-$(date +%s)"
ZONE="us-east1-b"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"
echo "[*] SETUP: Preparing to launch a VM instance: ${INSTANCE_NAME}"

# --- EXECUTION ---
echo "[*] EXECUTION: Launching a Compute Engine instance (simulating malicious image deployment)..."
# We use a standard image but the act of deployment is what we are simulating.
# In a real attack, the source image would be malicious.
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --machine-type "e2-micro" \
    --image-family "debian-11" \
    --image-project "debian-cloud" \
    --network "${NETWORK}" \
    --subnet "${SUBNET}" \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring \
    --no-address \
    --metadata="description=TTP Simulation T1204.003" \
    --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the instance exists and checking telemetry..."
MAX_RETRIES=3
RETRY_COUNT=0
SUCCESS=false

while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    sleep 10
    if run_gcloud compute instances list --project "${PROJECT_ID}" --filter="name:${INSTANCE_NAME}" --format="value(name)" | grep -q "${INSTANCE_NAME}"; then
        echo "[+] SUCCESS: Instance ${INSTANCE_NAME} was created and verified."
        SUCCESS=true
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    echo "[*] Validation retry $RETRY_COUNT/$MAX_RETRIES..."
done

if [ "$SUCCESS" = false ]; then
    echo "[-] FAILURE: Instance ${INSTANCE_NAME} was not found in listing after $MAX_RETRIES retries."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.Insert events..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.insert\" AND protoPayload.resourceName:\"${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary VM instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}" --quiet

echo ""
echo "[+] T1204.003 Simulation and Coverage mapping complete."
