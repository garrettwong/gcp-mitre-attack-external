#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1040 - Network Sniffing
# Tactics: credential-access, discovery
# 
# Description:
# Adversaries may passively sniff network traffic to capture information about an environment, 
# including authentication material passed over the network. 
# This script simulates network sniffing by executing tcpdump on a GCP VM instance via SSH.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
INSTANCE_NAME="mitre-sniff-test-$(date +%s)"
NETWORK_NAME="mitre-sniff-network-$(date +%s)"
REGION="us-east1"
ZONE="us-east1-b"

echo "====================================================================="
echo "Active Simulation for T1040 (Network Sniffing)..."
echo "Tactics: credential-access, discovery"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-ssh-iap" --project="${PROJECT_ID}" || true
    run_gcloud compute networks subnets delete "${NETWORK_NAME}-subnet" --region="${REGION}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating temporary networking and VM instance..."
echo "[*] Creating network ${NETWORK_NAME}..."
run_gcloud compute networks create "${NETWORK_NAME}" --subnet-mode=custom --project="${PROJECT_ID}"

echo "[*] Creating subnet ${NETWORK_NAME}-subnet..."
run_gcloud compute networks subnets create "${NETWORK_NAME}-subnet" \
    --network="${NETWORK_NAME}" \
    --range="10.0.0.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}"

echo "[*] Creating firewall rule for IAP SSH..."
run_gcloud compute firewall-rules create "${NETWORK_NAME}-allow-ssh-iap" \
    --network="${NETWORK_NAME}" \
    --allow=tcp:22 \
    --source-ranges="35.235.240.0/20" \
    --project="${PROJECT_ID}"

echo "[*] Creating VM instance ${INSTANCE_NAME}..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${NETWORK_NAME}-subnet" \
    --project="${PROJECT_ID}" \
    --metadata="enable-oslogin=TRUE" \
    --shielded-secure-boot \
    --shielded-vtpm \
    --shielded-integrity-monitoring \
    --no-address \
    --quiet

# Wait for instance to be ready
echo "[*] Waiting for instance to boot (30s)..."
sim_sleep 30

# 1. Execution (The Attack Simulation - Network Sniffing)
echo "[*] Phase 1: Execution - Simulating network sniffing with tcpdump..."
# We run tcpdump to capture 10 packets on any interface.
# This requires sudo privileges, which the default run_gcloud user usually has.
run_gcloud compute ssh "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --tunnel-through-iap \
    --command="sudo tcpdump -i any -c 10" \
    --quiet \
    --ssh-flag="-o StrictHostKeyChecking=no"

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (20s)..."
sim_sleep 20

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for telemetry..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# We look for SSH activity and SetMetadata events that might indicate the command execution
# Note: Real-time detection of 'tcpdump' inside an SSH session usually requires OS-level logging (e.g., auditd) 
# or specialized security agents (e.g., Container Threat Detection / Event Threat Detection).
LOG_QUERY="(logName:\"cloudaudit.googleapis.com%2Factivity\" OR logName:\"cloudaudit.googleapis.com%2Fdata_access\") AND (protoPayload.methodName:\"osLogin\" OR protoPayload.methodName:\"SetMetadata\" OR protoPayload.serviceName:\"oslogin.googleapis.com\") AND (resource.labels.instance_id:\"${INSTANCE_NAME}\" OR protoPayload.resourceName:\"${INSTANCE_NAME}\")"

echo "[*] Querying Cloud Logging for session activity..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5

echo "[+] Active simulation execution and validation complete for T1040."
