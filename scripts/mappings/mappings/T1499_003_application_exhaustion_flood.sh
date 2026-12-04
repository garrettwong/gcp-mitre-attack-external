#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1499.003 - Application Exhaustion Flood
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may target resource intensive features of applications to cause a denial of service (DoS), 
# denying availability to those applications.
#
# This script simulates T1499.003 by creating a "Target" VM running a resource-intensive Python web service
# and an "Attacker" VM that attempts to exhaust the application's resources.

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
REGION="us-east1"
ZONE="us-east1-b"
NETWORK_NAME="mitre-t1499-003-net-$(date +%s)"
SUBNET_NAME="${NETWORK_NAME}-subnet"
TARGET_NAME="ttp-sim-t1499-003-target-$(date +%s)"
ATTACKER_NAME="ttp-sim-t1499-003-attacker-$(date +%s)"

# Google Cloud Colors
BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${BLUE}=====================================================================${NC}"
echo -e "${BLUE}⭐ Evaluating GCP Coverage for T1499.003 (Application Exhaustion Flood)${NC}"
echo -e "${BLUE}Tactics: impact${NC}"
echo -e "${BLUE}=====================================================================${NC}"

# Cleanup function
cleanup() {
    echo -e "${YELLOW}[*] Phase 3: Teardown - Cleaning up resources...${NC}"
    run_gcloud compute instances delete "${TARGET_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute instances delete "${ATTACKER_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-internal" --project="${PROJECT_ID}" || true
    run_gcloud compute firewall-rules delete "${NETWORK_NAME}-allow-ssh-iap" --project="${PROJECT_ID}" || true
    run_gcloud compute networks subnets delete "${SUBNET_NAME}" --region="${REGION}" --project="${PROJECT_ID}" || true
    run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
    # Remove the mktemp'd app file if it was created (guarded: cleanup also
    # runs when the script exits before the file is created).
    [ -n "${TARGET_APP:-}" ] && rm -f "${TARGET_APP}"
    rm -f /tmp/target_app_t1499_003.py /tmp/attacker_script_t1499_003.sh
}
trap cleanup EXIT

# --- 0. Infrastructure Setup ---
echo -e "${YELLOW}[*] Phase 0: Setup - Creating temporary networking and VM instances...${NC}"

run_gcloud compute networks create "${NETWORK_NAME}" --subnet-mode=custom --project="${PROJECT_ID}"

run_gcloud compute networks subnets create "${SUBNET_NAME}" \
    --network="${NETWORK_NAME}" \
    --range="10.0.1.0/24" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --enable-flow-logs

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

# Prepare resource-intensive application
# Use mktemp so concurrent runs cannot clobber each other's app file.
TARGET_APP=$(mktemp /tmp/target_app_t1499_003.XXXXXXXX.py)
cat <<EOF > "${TARGET_APP}"
from http.server import BaseHTTPRequestHandler, HTTPServer
import time
import math

class IntensiveHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/intensive':
            # Simulate CPU intensive task
            result = 0
            for i in range(1000000):
                result += math.sqrt(i)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Processed intensive task")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Healthy")

def run():
    server_address = ('', 8080)
    httpd = HTTPServer(server_address, IntensiveHandler)
    print("Starting server...")
    httpd.serve_forever()

if __name__ == "__main__":
    run()
EOF

echo -e "${YELLOW}[*] Creating Target instance ${TARGET_NAME}...${NC}"
run_gcloud compute instances create "${TARGET_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project="${PROJECT_ID}" \
    --subnet="${SUBNET_NAME}" \
    --shielded-secure-boot \
    --metadata-from-file="startup-script-custom=${TARGET_APP}" \
    --metadata="startup-script=python3 ${TARGET_APP} &" \
    --no-address --quiet

TARGET_IP=$(run_gcloud compute instances describe "${TARGET_NAME}" --zone="${ZONE}" --project="${PROJECT_ID}" --format="get(networkInterfaces[0].networkIP)")

echo -e "${YELLOW}[*] Creating Attacker instance ${ATTACKER_NAME}...${NC}"
run_gcloud compute instances create "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project="${PROJECT_ID}" \
    --subnet="${SUBNET_NAME}" \
    --shielded-secure-boot \
    --no-address --quiet

# Wait for setup
if [ "$SIMULATE_GCP" = "true" ]; then
    sleep 2
else
    echo -e "${YELLOW}[*] Waiting for instances to be ready (45s)...${NC}"
    sleep 45
fi

# --- 1. Execution ---
echo -e "${GREEN}[*] Phase 1: Execution - Simulating Application Exhaustion Flood...${NC}"

# Use curl in a loop to hit the intensive endpoint
run_gcloud compute ssh "${ATTACKER_NAME}" \
    --zone="${ZONE}" \
    --project="${PROJECT_ID}" \
    --tunnel-through-iap \
    --command="for i in {1..50}; do curl -s http://${TARGET_IP}:8080/intensive & done; wait" \
    --quiet \
    --ssh-flag="-o StrictHostKeyChecking=no"

# --- 2. Validation ---
echo -e "${GREEN}[*] Phase 2: Validation - Checking Telemetry...${NC}"

echo -e "${YELLOW}[*] Checking for HTTP traffic logs in VPC Flow Logs...${NC}"
run_gcloud logging read "resource.type=\"gce_subnetwork\" AND jsonPayload.connection.dest_ip=\"${TARGET_IP}\" AND jsonPayload.connection.dest_port=8080" \
    --project="${PROJECT_ID}" --limit 5 --format="json"

echo -e "${YELLOW}[*] Querying SCC for potential DoS detections...${NC}"
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category:\"DOS\"" \
    --limit=5 --format="json"
fi

echo -e "${GREEN}[+] T1499.003 Active Simulation Complete.${NC}"
