#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1498 - Network Denial of Service
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may perform Network Denial of Service (DoS) attacks to degrade or block the availability of targeted resources to users. 
# Network DoS can be performed by exhausting the network bandwidth services or by exhausting the resources of the target system.
#
# This script simulates a Network Denial of Service attempt by creating a target and an attacker VM,
# and performing a network flood between them to trigger VPC Flow Logs and demonstrate detection capabilities.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
NETWORK_NAME="mitre-t1498-network-$(date +%s)"
SUBNET_NAME="${NETWORK_NAME}-subnet"
REGION="us-east1"
ZONE="us-east1-b"

TARGET_NAME="mitre-t1498-target-$(date +%s)"
ATTACKER_NAME="mitre-t1498-attacker-$(date +%s)"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1498 (Network Denial of Service)..."
echo "Tactics: impact"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud compute instances delete "${TARGET_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute instances delete "${ATTACKER_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-internal" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-ssh-iap" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute networks subnets delete "${SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --quiet || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" --quiet || true
}
trap cleanup EXIT

# --- 0. Infrastructure Setup ---
echo "[*] Phase 0: Setup - Creating temporary networking and VM instances..."
echo "[*] Creating network ${NETWORK_NAME}..."
run_gcloud compute networks create "${NETWORK_NAME}" --subnet-mode=custom --project="${PROJECT_ID}"

echo "[*] Creating subnet ${SUBNET_NAME} with VPC Flow Logs enabled..."
run_gcloud compute networks subnets create "${SUBNET_NAME}" \
    --network="${NETWORK_NAME}" \
    --range="10.0.1.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --enable-flow-logs

echo "[*] Creating firewall rules..."
run_gcloud compute firewall-rules create "${NETWORK_NAME}-allow-internal" \
    --network="${NETWORK_NAME}" \
    --allow=tcp,udp,icmp \
    --source-ranges="10.0.1.0/24" \
    --project="${PROJECT_ID}"

run_gcloud compute firewall-rules create "${NETWORK_NAME}-allow-ssh-iap" \
    --network="${NETWORK_NAME}" \
    --allow=tcp:22 \
    --source-ranges="35.235.240.0/20" \
    --project="${PROJECT_ID}"

echo "[*] Creating Target instance ${TARGET_NAME}..."
run_gcloud compute instances create "${TARGET_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${SUBNET_NAME}" \
    --project="${PROJECT_ID}" \
    --shielded-secure-boot \
    --no-address \
    --quiet

TARGET_IP=$(run_gcloud compute instances describe "${TARGET_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --format="get(networkInterfaces[0].networkIP)")

echo "[*] Creating Attacker instance ${ATTACKER_NAME}..."
run_gcloud compute instances create "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --image-family="debian-11" \
    --image-project="debian-cloud" \
    --subnet="${SUBNET_NAME}" \
    --project="${PROJECT_ID}" \
    --shielded-secure-boot \
    --no-address \
    --quiet

# Wait for instances to be ready
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[*] Simulation mode: Skipping long wait..."
    sleep 2
else
    echo "[*] Waiting for instances to boot (45s)..."
    sleep 45
fi

# --- 1. Execution (The Attack Simulation - Network DoS) ---
echo "[*] Phase 1: Execution - Simulating Network Denial of Service (ICMP Flood)..."

if [ -z "${TARGET_IP}" ]; then
    echo "[!] Error: TARGET_IP is empty. Instance creation likely failed."
    exit 1
fi

# We use ping with flood mode (-f) to perform an ICMP flood from the attacker to the target.
# This generates high volume of traffic in VPC Flow Logs.
run_gcloud compute ssh "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --tunnel-through-iap \
    --command="sudo ping -f -c 5000 ${TARGET_IP}" \
    --quiet \
    --ssh-flag="-o StrictHostKeyChecking=no"

# Give logs a few seconds to propagate
if [ "$SIMULATE_GCP" = "true" ]; then
    sleep 2
else
    echo "[*] Waiting for telemetry to propagate (30s)..."
    sleep 30
fi

# --- 2. Detection & Telemetry (Validation) ---
echo "[*] Phase 2: Validation - Checking Telemetry and Coverage..."

# 2a. Prevention Check (Org Policies)
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableVpcExternalIpv6 --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2b. Detection Check (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category:\"DOS\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 2c. Telemetry Check (VPC Flow Logs)
echo "[*] Simulating VPC Flow Logs query for telemetry..."
# Query for the specific traffic between attacker and target
FLOW_LOG_QUERY="resource.type=\"gce_subnetwork\" AND resource.labels.subnetwork_name=\"${SUBNET_NAME}\" AND jsonPayload.connection.dest_ip=\"${TARGET_IP}\""
run_gcloud logging read "${FLOW_LOG_QUERY}" --project="${PROJECT_ID}" --limit=10 --format="table(timestamp, jsonPayload.connection.src_ip, jsonPayload.connection.dest_ip, jsonPayload.bytes_sent, jsonPayload.packets_sent)"

echo "[+] Active simulation execution and validation complete for T1498."
