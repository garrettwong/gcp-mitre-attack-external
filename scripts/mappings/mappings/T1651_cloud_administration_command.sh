#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1651 - Cloud Administration Command
# Tactics: execution
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may abuse cloud management services to execute commands within virtual machines. 
# In GCP, this can be achieved by using the `run_gcloud compute ssh` command or by modifying 
# instance metadata to include startup scripts that execute with root privileges.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1651-$(date +%s)"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1651 (Cloud Administration Command)..."
echo "Tactics: execution"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Disabling serial port access is a common hardening measure
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/compute.disableSerialPortAccess not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXECUTION: CLOUD_ADMINISTRATION_COMMAND\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"v1.compute.instances.setMetadata\" OR protoPayload.methodName=\"v1.compute.instances.addAccessConfig\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1651 - Cloud Administration Command"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Finding a suitable network/subnet..."
SUBNET=$(run_gcloud compute networks subnets list --regions="${ZONE%-*}" --format="value(name)" --limit=1)
NETWORK_URL=$(run_gcloud compute networks subnets describe "$SUBNET" --region="${ZONE%-*}" --format="value(network)")
NETWORK=$(echo "$NETWORK_URL" | rev | cut -d/ -f1 | rev)

if [ -z "$SUBNET" ]; then
    echo "[!] No subnet found in region ${ZONE%-*}. Attempting to create one..."
    # This might fail if we don't have permissions, but let's try a fallback
    exit 1
fi

echo "[*] SETUP: Creating a temporary Compute Instance in network $NETWORK, subnet $SUBNET..."
if run_gcloud compute instances create "${INSTANCE_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --machine-type="e2-micro" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --metadata=enable-oslogin=TRUE \
    --maintenance-policy=TERMINATE \
    --provisioning-model=SPOT \
    --shielded-secure-boot \
    --no-address \
    --quiet; then
    CREATED_INSTANCE=true
else
    echo "[!] Failed to create instance. This simulation requires a running instance."
    exit 1
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Abusing Cloud Administration Commands..."

# Method 1: Using Metadata for Startup Script Execution
echo "[*] Method 1: Injecting a startup-script via metadata..."
run_gcloud compute instances add-metadata "${INSTANCE_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --metadata startup-script="#!/bin/bash
echo 'T1651 Simulation - Running as root from startup-script' > /tmp/t1651_test.txt
hostname >> /tmp/t1651_test.txt" \
    --quiet

# Method 2: Simulating SSH command execution (requires IAP or public access, we'll try to just trigger the audit event)
echo "[*] Method 2: Attempting remote command execution via run_gcloud compute ssh..."
# We use --dry-run or a command that triggers the API call for 'send-ssh-keys' if oslogin is disabled, 
# or just the attempt itself. Since OS Login is enabled, it uses OS Login API.
run_gcloud compute ssh "${INSTANCE_NAME}" \
    --project "${PROJECT_ID}" \
    --zone "${ZONE}" \
    --command="whoami; hostname" \
    --tunnel-through-iap \
    --quiet || echo "[!] SSH attempt failed (expected if IAP/firewall not fully ready), but API call was likely logged."

# --- VALIDATION ---
echo "[*] VALIDATION: Checking Cloud Audit Logs for execution telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

run_gcloud logging read "resource.type=\"gce_instance\" AND protoPayload.methodName:(\"setMetadata\" OR \"oslogin.v1.ImportSshPublicKey\")" \
    --project "${PROJECT_ID}" \
    --limit 10 \
    --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.request.metadata.items[0].key:label=METADATA_KEY)"

# --- TEARDOWN ---
if [ "$CREATED_INSTANCE" = true ]; then
    echo "[*] TEARDOWN: Removing temporary Compute Instance..."
    run_gcloud compute instances delete "${INSTANCE_NAME}" \
        --project "${PROJECT_ID}" \
        --zone "${ZONE}" \
        --quiet
fi

echo ""
echo "[+] T1651 Simulation and Coverage mapping complete."
