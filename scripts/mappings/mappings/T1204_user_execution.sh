#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1204 - User Execution
# Tactics: execution
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may rely upon specific actions by a user in order to gain execution. 
# In a GCP context, this often involves social engineering a user into running a 
# malicious script, command, or deploying a resource (like a VM) with malicious 
# configurations (like startup scripts).

# Fallback for run_gcloud if common.sh is missing or doesn't define it

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1204 (User Execution)..."
echo "Tactics: execution"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Prevention: Restricting startup scripts or untrusted images
run_gcloud org-policies describe constraints/compute.trustedImageProjects --project "${PROJECT_ID}" || echo "Policy compute.trustedImageProjects not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXECUTION: USER_EXECUTION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Look for instance creation with startup scripts
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\" AND protoPayload.request.metadata.items.key=\"startup-script\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1204 - User Execution (Socially Engineered VM Deployment)"
echo "====================================================================="

# --- SETUP ---
INSTANCE_NAME="ttp-sim-t1204-$(date +%s)"
ZONE="us-east1-b"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"
echo "[*] SETUP: Preparing to simulate user execution via VM launch: ${INSTANCE_NAME}"

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating a user being tricked into launching a VM with a startup script..."
# The startup script represents the malicious payload that the user unknowingly executes.
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --machine-type "e2-micro" \
    --image-family "debian-11" \
    --image-project "debian-cloud" \
    --network "${NETWORK}" \
    --subnet "${SUBNET}" \
    --metadata="startup-script=echo 'Malicious execution simulation'; hostname > /tmp/executed.txt" \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring \
    --no-address \
    --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the instance exists and checking telemetry..."
if run_gcloud compute instances describe "${INSTANCE_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}" &> /dev/null; then
    echo "[+] SUCCESS: Instance ${INSTANCE_NAME} was created."
else
    echo "[-] FAILURE: Instance ${INSTANCE_NAME} was not found."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Instances.Insert events with startup-script..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.insert\" AND protoPayload.resourceName:\"${INSTANCE_NAME}\" AND protoPayload.request.metadata.items.key=\"startup-script\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary VM instance..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --project "${PROJECT_ID}" --zone "${ZONE}" --quiet

echo ""
echo "[+] T1204 Simulation and Coverage mapping complete."
