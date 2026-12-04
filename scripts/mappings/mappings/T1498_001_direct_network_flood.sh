#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1498.001 - Direct Network Flood
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. 
# This script simulates T1498.001 by creating two VMs: one "Attacker" and one "Target", 
# and having the Attacker send a high volume of traffic to the Target using standard tools.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
ATTACKER_NAME="ttp-sim-t1498-001-attacker-$(date +%s)"
TARGET_NAME="ttp-sim-t1498-001-target-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1498.001 (Direct Network Flood)..."
echo "Tactics: impact"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# While there isn't a direct "Direct Network Flood" policy, we check for related network constraints
run_gcloud org-policies describe constraints/compute.disableVpcExternalIpv6 --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXFILTRATION: NETWORK_EXFILTRATION_ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1498.001 - Direct Network Flood"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating Target VM..."
run_gcloud compute instances create "${TARGET_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --no-address --quiet || { echo "Failed to create target instance. Exiting."; exit 1; }

TARGET_IP=$(run_gcloud compute instances describe "${TARGET_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --format="get(networkInterfaces[0].networkIP)")
echo "[*] SETUP: Target Internal IP: ${TARGET_IP}"

# Create a temporary startup script for the attacker
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/startup_script_t1498_001.XXXXXXXX.sh)
cat <<EOF > "${STARTUP_SCRIPT}"
#! /bin/bash
# Install tool for flooding (iperf3 or just use /dev/urandom with nc)
apt-get update && apt-get install -y iperf3 netcat-openbsd

# Simple UDP flood using netcat if iperf3 fails or for quick burst
# Sending random data to port 9999
for i in {1..100}; do
    timeout 5s cat /dev/urandom | nc -u ${TARGET_IP} 9999 &
done
wait
EOF

echo "[*] SETUP: Creating Attacker VM with startup script..."
run_gcloud compute instances create "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" \
    --no-address --quiet || { echo "Failed to create attacker instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Direct network flood simulation is running via attacker startup script..."

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying simulation intent and telemetry..."
echo "Waiting 120 seconds for instances to start and run flood..."
sleep 120

# Check VPC Flow Logs if enabled (assuming they might be for this network)
echo "Checking for network traffic in VPC Flow Logs (if enabled)..."
run_gcloud logging read "resource.type=\"gce_subnetwork\" AND jsonPayload.connection.dest_ip=\"${TARGET_IP}\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, jsonPayload.connection.src_ip, jsonPayload.connection.dest_ip, jsonPayload.bytes_sent)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary instances..."
run_gcloud compute instances delete "${ATTACKER_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
run_gcloud compute instances delete "${TARGET_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "[+] T1498.001 Simulation and Coverage mapping complete."
