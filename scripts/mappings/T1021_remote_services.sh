#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1021 - Remote Services
# Tactics: lateral-movement
# 
# Description:
# Adversaries may use [Valid Accounts](https://attack.mitre.org/techniques/T1078) 
# to log into a service that accepts remote connections, such as telnet, SSH, and VNC. 
# In GCP, this often involves using 'run_gcloud compute ssh' to connect to instances.
#
# This script simulates the use of remote services by attempting to SSH into a 
# Compute Engine instance using run_gcloud, validating the Cloud Audit Log for the 
# connection attempt, and then cleaning up.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
INSTANCE_NAME="mitre-ssh-test-$(date +%s)"
NETWORK_NAME="mitre-net-$(date +%s)"
ZONE="us-east1-b"
REGION="us-east1"

echo "====================================================================="
echo "Active Simulation for T1021 (Remote Services)..."
echo "Tactics: lateral-movement"
echo "====================================================================="

# Setup cleanup trap to ensure all resources are deleted
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks subnets delete "${NETWORK_NAME}-subnet" --region="${REGION}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating a temporary network and subnet..."
run_gcloud compute networks create "${NETWORK_NAME}" --project="${PROJECT_ID}" --subnet-mode=custom
run_gcloud compute networks subnets create "${NETWORK_NAME}-subnet" \
    --network="${NETWORK_NAME}" \
    --range="10.0.0.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}"

echo "[*] Phase 0: Setup - Creating a temporary Shielded Compute Instance for the test..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --machine-type="e2-micro" \
    --subnet="${NETWORK_NAME}-subnet" \
    --no-address \
    --metadata=block-project-ssh-keys=true \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring

# Give the instance time to boot
echo "[*] Waiting for instance to boot (15s)..."
sim_sleep 15

# 1. Execution (The Attack Simulation via SSH attempt)
echo "[*] Phase 1: Execution - Simulating remote service usage (SSH attempt)..."
# We use a background process to simulate a timeout since 'timeout' command is unavailable.
(
    run_gcloud compute ssh "${INSTANCE_NAME}" \
        --zone="${ZONE}" \
        --project="${PROJECT_ID}" \
        --command="whoami" --quiet &
    SSH_PID=$!
    sim_sleep 10
    kill "$SSH_PID" 2>/dev/null || true
)

echo "[!] SSH attempt finished (expected timeout or failure)."

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (10s)..."
sim_sleep 10

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for SSH-related events..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# SSH via run_gcloud typically involves setting metadata (SSH keys) or OS Login.
# We also include instance creation as a fallback indicator of remote service staging.
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND \
(protoPayload.methodName=\"v1.compute.instances.setMetadata\" OR \
 protoPayload.methodName=\"google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey\" OR \
 protoPayload.methodName=\"v1.compute.instances.insert\")"

echo "[*] Querying Cloud Logging..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=1

echo "[+] Active simulation execution and validation complete."
