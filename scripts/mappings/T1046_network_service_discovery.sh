#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1046 - Network Service Discovery
# Tactics: discovery
# 
# Description:
# Adversaries may attempt to get a listing of services running on remote hosts and 
# local network infrastructure devices, including those that may be vulnerable to 
# remote software exploitation. 
#
# This script simulates network service discovery by executing an nmap scan 
# from one GCP VM instance against another in the same VPC.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
NETWORK_NAME="mitre-discovery-network-$(date +%s)"
SUBNET_NAME="${NETWORK_NAME}-subnet"
REGION="us-east1"
ZONE="us-east1-b"

SCANNER_INSTANCE="mitre-scanner-$(date +%s)"
TARGET_INSTANCE="mitre-target-$(date +%s)"

echo "====================================================================="
echo "Active Simulation for T1046 (Network Service Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${SCANNER_INSTANCE}" "${TARGET_INSTANCE}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-ssh-iap" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-internal" --project="${PROJECT_ID}" || true
    run_gcloud compute networks subnets delete "${SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating temporary networking and VM instances..."
echo "[*] Creating network ${NETWORK_NAME}..."
run_gcloud compute networks create "${NETWORK_NAME}" --subnet-mode=custom --project="${PROJECT_ID}"

echo "[*] Creating subnet ${SUBNET_NAME}..."
run_gcloud compute networks subnets create "${SUBNET_NAME}" \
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

echo "[*] Creating firewall rule for internal discovery..."
run_gcloud compute firewall-rules create "${NETWORK_NAME}-allow-internal" \
    --network="${NETWORK_NAME}" \
    --allow=tcp,udp,icmp \
    --source-ranges="10.0.0.0/24" \
    --project="${PROJECT_ID}"

echo "[*] Creating target instance ${TARGET_INSTANCE}..."
run_gcloud compute instances create "${TARGET_INSTANCE}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${SUBNET_NAME}" \
    --project="${PROJECT_ID}" \
    --no-address \
    --quiet

echo "[*] Creating scanner instance ${SCANNER_INSTANCE}..."
run_gcloud compute instances create "${SCANNER_INSTANCE}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${SUBNET_NAME}" \
    --project="${PROJECT_ID}" \
    --no-address \
    --quiet

# Wait for instances to be ready
echo "[*] Waiting for instances to boot (45s)..."
sim_sleep 45

# Get target IP
TARGET_IP=$(run_gcloud compute instances describe "${TARGET_INSTANCE}" \
    --zone="${ZONE}" --project="${PROJECT_ID}" \
    --format='get(networkInterfaces[0].networkIP)')

# If in simulation mode, TARGET_IP will contain the [MOCK...] string, which is fine for display
# but we should ensure the execution phase uses it safely.
echo "[*] Target IP: ${TARGET_IP}"

# 1. Execution (The Attack Simulation - Network Service Discovery)
echo "[*] Phase 1: Execution - Simulating network service discovery with nmap..."

# We use 'run_gcloud compute ssh' to run nmap from the scanner instance
# First install nmap, then scan the target
run_gcloud compute ssh "${SCANNER_INSTANCE}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --tunnel-through-iap \
    --command="sudo apt-get update && sudo apt-get install -y nmap && nmap -Pn ${TARGET_IP}" \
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

# We look for SSH activity and potentially VPC Flow Logs if enabled (though usually not by default in this setup)
# We can also check for SCC findings related to discovery if the scanner instance is flagged
LOG_QUERY="(logName:\"cloudaudit.googleapis.com%2Factivity\" OR logName:\"cloudaudit.googleapis.com%2Fdata_access\") AND (protoPayload.methodName:\"osLogin\" OR protoPayload.methodName:\"SetMetadata\") AND (resource.labels.instance_id:\"${SCANNER_INSTANCE}\" OR protoPayload.resourceName:\"${SCANNER_INSTANCE}\")"

echo "[*] Querying Cloud Logging for scanner activity..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5

echo "[+] Active simulation execution and validation complete for T1046."
