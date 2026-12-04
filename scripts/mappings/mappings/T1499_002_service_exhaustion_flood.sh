#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1499.002 - Service Exhaustion Flood
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may target different network services provided by systems to conduct a denial of service (DoS). 
# This script simulates T1499.002 by creating a "Target" VM running a web service 
# and an "Attacker" VM that attempts to exhaust the service's resources with a flood of requests.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
ATTACKER_NAME="ttp-sim-t1499-002-attacker-$(date +%s)"
TARGET_NAME="ttp-sim-t1499-002-target-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

# Function fallback if common.sh is not available

# Google Cloud Colors for output
BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}=====================================================================${NC}"
echo -e "${BLUE}Evaluating GCP Coverage for T1499.002 (Service Exhaustion Flood)...${NC}"
echo -e "${BLUE}Tactics: impact${NC}"
echo -e "${BLUE}Project ID: ${PROJECT_ID}${NC}"
echo -e "${BLUE}=====================================================================${NC}"

# 1. Prevention / Organization Policies
echo -e "${YELLOW}[*] Checking associated Organization Policies...${NC}"
run_gcloud org-policies describe constraints/compute.disableVpcExternalIpv6 --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo -e "${YELLOW}[*] Querying Security Command Center for related findings...${NC}"
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DOS: SERVICE_EXHAUSTION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo -e "${YELLOW}[*] Simulating Cloud Logging query for telemetry...${NC}"
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo -e "${BLUE}=====================================================================${NC}"
echo -e "${BLUE}ACTIVE SIMULATION: T1499.002 - Service Exhaustion Flood${NC}"
echo -e "${BLUE}=====================================================================${NC}"

# --- SETUP ---
echo -e "${YELLOW}[*] SETUP: Creating Target VM (Web Service)...${NC}"
# Startup script to run a simple web server
# Use mktemp so concurrent runs cannot clobber each other's script.
TARGET_STARTUP=$(mktemp /tmp/target_startup_t1499_002.XXXXXXXX.sh)
cat <<EOF > "${TARGET_STARTUP}"
#! /bin/bash
apt-get update && apt-get install -y nginx
systemctl start nginx
EOF

run_gcloud compute instances create "${TARGET_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${TARGET_STARTUP}" \
    --no-address --quiet || { echo -e "${RED}Failed to create target instance. Exiting.${NC}"; exit 1; }

TARGET_IP=$(run_gcloud compute instances describe "${TARGET_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --format="get(networkInterfaces[0].networkIP)")
echo -e "${GREEN}[*] SETUP: Target Internal IP: ${TARGET_IP}${NC}"

# Create a temporary startup script for the attacker
# Use mktemp so concurrent runs cannot clobber each other's script.
ATTACKER_STARTUP=$(mktemp /tmp/attacker_startup_t1499_002.XXXXXXXX.sh)
cat <<EOF > "${ATTACKER_STARTUP}"
#! /bin/bash
apt-get update && apt-get install -y apache2-utils

# Simple Service Exhaustion using ab (Apache Benchmark)
# Sending a large number of concurrent requests to the target
ab -n 10000 -c 100 http://${TARGET_IP}/
EOF

echo -e "${YELLOW}[*] SETUP: Creating Attacker VM with flooding script...${NC}"
run_gcloud compute instances create "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${ATTACKER_STARTUP}" \
    --no-address --quiet || { echo -e "${RED}Failed to create attacker instance. Exiting.${NC}"; exit 1; }

# --- EXECUTION ---
echo -e "${GREEN}[*] EXECUTION: Service exhaustion flood simulation is running via attacker startup script...${NC}"

# --- VALIDATION ---
echo -e "${YELLOW}[*] VALIDATION: Verifying simulation intent and telemetry...${NC}"
echo "Waiting 180 seconds for instances to start and run exhaustion flood..."
sleep 180

# Check for logs indicating high traffic or potential DoS
echo -e "${YELLOW}Checking Cloud Logging for HTTP request spikes (if Load Balancing/Logging enabled)...${NC}"
run_gcloud logging read "resource.type=\"gce_instance\" AND resource.labels.instance_id=\"$(run_gcloud compute instances describe "${TARGET_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --format='get(id)')\"" \
    --project "${PROJECT_ID}" --limit 10

# Check VPC Flow Logs for high connection count to target
echo -e "${YELLOW}Checking VPC Flow Logs for traffic volume to ${TARGET_IP}...${NC}"
run_gcloud logging read "resource.type=\"gce_subnetwork\" AND jsonPayload.connection.dest_ip=\"${TARGET_IP}\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, jsonPayload.connection.src_ip, jsonPayload.connection.dest_ip, jsonPayload.bytes_sent)"

# --- TEARDOWN ---
echo -e "${YELLOW}[*] TEARDOWN: Removing temporary instances...${NC}"
run_gcloud compute instances delete "${ATTACKER_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
run_gcloud compute instances delete "${TARGET_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
rm -f "${TARGET_STARTUP}" "${ATTACKER_STARTUP}"

echo ""
echo -e "${GREEN}[+] T1499.002 Simulation and Coverage mapping complete.${NC}"
