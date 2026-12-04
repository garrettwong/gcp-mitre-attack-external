#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# ssh-keygen is called directly below (host-side key generation).
require_cmd ssh-keygen
# MITRE ATT&CK Mapping Script
# Technique: T1098.004 - SSH Authorized Keys
# Tactics: persistence, privilege-escalation
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may modify the SSH <code>authorized_keys</code> file to maintain persistence on a victim host. 
# In GCP, this is often achieved by modifying the 'ssh-keys' metadata at the project or instance level.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1098.004 (SSH Authorized Keys)..."
echo "Tactics: persistence, privilege-escalation"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Policy to disable project-wide SSH keys (forces instance-level management)
run_gcloud org-policies describe constraints/compute.disableProjectLookups --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: SSH_KEY_ADDED\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.setMetadata\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1098.004 - SSH Authorized Keys Persistence"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Compute Instance and SSH key..."
INSTANCE_NAME="ttp-sim-t1098-004-$(date +%s)"
ZONE="us-east1-b"
KEY_FILE="./id_rsa_ttp_sim"

# Create a dummy SSH key
ssh-keygen -t rsa -N "" -f "${KEY_FILE}" -C "ttp-sim-user"

# Create a small instance
# Using --no-address to avoid needing an external IP if not available
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --metadata="block-project-ssh-keys=true" \
    --tags="ttp-simulation" \
    --shielded-secure-boot \
    --no-address

# --- EXECUTION ---
echo "[*] EXECUTION: Adding SSH key to instance metadata for persistence..."
PUB_KEY=$(cat "${KEY_FILE}.pub")
# Format for metadata is 'username:ssh-key'
run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --metadata="ssh-keys=ttp-sim-user:${PUB_KEY}" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying metadata update and telemetry..."
# Verify metadata
echo "Verifying SSH key in instance metadata..."
run_gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}" \
    --format="json(metadata.items)" | grep "ttp-sim-user"

# Check logs (with a small delay)
echo "Waiting for logs to propagate..."
sleep 20
echo "Checking logs for setMetadata events..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.instances.setMetadata\" AND protoPayload.resourceName=\"projects/${PROJECT_ID}/zones/${ZONE}/instances/${INSTANCE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 5

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm "${KEY_FILE}" "${KEY_FILE}.pub"

echo ""
echo "[+] T1098.004 Simulation and Coverage mapping complete."
