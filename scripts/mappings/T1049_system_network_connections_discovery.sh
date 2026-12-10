#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1049 - System Network Connections Discovery
# Tactics: discovery
# 
# Description:
# Adversaries may attempt to get a listing of network connections to or from the compromised system 
# they are currently accessing or from remote systems by querying for information over the network.
#
# This script simulates system network connections discovery by executing commands like 'netstat', 
# 'ss', or 'lsof' on a GCP VM instance.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
NETWORK_NAME="mitre-t1049-network-$(date +%s)"
SUBNET_NAME="${NETWORK_NAME}-subnet"
REGION="us-east1"
ZONE="us-east1-b"

INSTANCE_NAME="mitre-t1049-vm-$(date +%s)"

echo "====================================================================="
echo "Active Simulation for T1049 (System Network Connections Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-ssh-iap" --project="${PROJECT_ID}" || true
    run_gcloud compute networks subnets delete "${SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating temporary networking and VM instance..."
echo "[*] Creating network ${NETWORK_NAME}..."
run_gcloud compute networks create "${NETWORK_NAME}" --subnet-mode=custom --project="${PROJECT_ID}"

echo "[*] Creating subnet ${SUBNET_NAME}..."
run_gcloud compute networks subnets create "${SUBNET_NAME}" \
    --network="${NETWORK_NAME}" \
    --range="10.0.1.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}"

echo "[*] Creating firewall rule for IAP SSH..."
run_gcloud compute firewall-rules create "${NETWORK_NAME}-allow-ssh-iap" \
    --network="${NETWORK_NAME}" \
    --allow=tcp:22 \
    --source-ranges="35.235.240.0/20" \
    --project="${PROJECT_ID}"

echo "[*] Creating instance ${INSTANCE_NAME}..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${SUBNET_NAME}" \
    --project="${PROJECT_ID}" \
    --no-address \
    --quiet

# Wait for instance to be ready
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[*] Simulation mode: Skipping long wait..."
    sim_sleep 2
else
    echo "[*] Waiting for instance to boot (45s)..."
    sim_sleep 45
fi

# 1. Execution (The Attack Simulation - System Network Connections Discovery)
echo "[*] Phase 1: Execution - Discovering network connections and topology..."

# 1a. Host-based discovery (netstat, ss, lsof)
echo "[*] Executing host-based discovery commands via SSH..."
run_gcloud compute ssh "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --tunnel-through-iap \
    --command="echo '--- netstat ---' && netstat -ant || echo 'netstat not found'; echo '--- ss ---' && ss -tulpn || echo 'ss not found'; echo '--- lsof ---' && sudo lsof -i || echo 'lsof not found'" \
    --quiet \
    --ssh-flag="-o StrictHostKeyChecking=no"

# 1b. Cloud-native discovery (topology discovery from the "system")
# Adversaries may also use the cloud CLI or API if available to discover the broader network.
echo "[*] Executing cloud-native network discovery..."
run_gcloud compute networks list --project="${PROJECT_ID}"
run_gcloud compute networks subnets list --project="${PROJECT_ID}" --regions="${REGION}"
run_gcloud compute firewall-rules list --project="${PROJECT_ID}" \
    --filter="network: ${NETWORK_NAME}"

# Give logs a few seconds to propagate
if [ "$SIMULATE_GCP" = "true" ]; then
    sim_sleep 2
else
    echo "[*] Waiting for telemetry to propagate (20s)..."
    sim_sleep 20
fi

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for telemetry..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry

# Look for SSH activity and command execution telemetry if available via OS Login or Metadata
LOG_QUERY="(logName:\"cloudaudit.googleapis.com%2Factivity\" OR logName:\"cloudaudit.googleapis.com%2Fdata_access\") AND (protoPayload.methodName:\"osLogin\" OR protoPayload.methodName:\"SetMetadata\") AND (resource.labels.instance_id:\"${INSTANCE_NAME}\" OR protoPayload.resourceName:\"${INSTANCE_NAME}\")"

echo "[*] Querying Cloud Logging for instance activity..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5

echo "[+] Active simulation execution and validation complete for T1049."
