#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1580 - Cloud Infrastructure Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to discover infrastructure and resources that are available within an infrastructure-as-a-service (IaaS) environment.
# This includes compute service resources such as instances, networks, and storage components.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1580 (Cloud Infrastructure Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/compute.disableSerialPortAccess not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: INFRASTRUCTURE DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.compute.v1.Instances.List\" OR protoPayload.methodName=\"google.compute.v1.Networks.List\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1580 - Cloud Infrastructure Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary compute network to discover..."
NETWORK_NAME="ttp-sim-t1580-$(date +%s)"
if run_gcloud compute networks create "${NETWORK_NAME}" --project "${PROJECT_ID}" --subnet-mode=auto --quiet; then
    CREATED_NETWORK=true
else
    echo "[!] Failed to create network, proceeding with existing resources."
    CREATED_NETWORK=false
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Cloud Infrastructure Discovery..."

echo "Listing compute instances..."
run_gcloud compute instances list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing VPC networks..."
run_gcloud compute networks list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing subnets..."
run_gcloud compute networks subnets list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing firewall rules..."
run_gcloud compute firewall-rules list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing disks..."
run_gcloud compute disks list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing snapshots..."
run_gcloud compute snapshots list --project "${PROJECT_ID}" --limit 10 --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent Infrastructure Discovery events..."
run_gcloud logging read "protoPayload.methodName:(\"v1.Instances.List\" OR \"v1.Networks.List\" OR \"v1.FirewallRules.List\" OR \"v1.Disks.List\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
if [ "$CREATED_NETWORK" = true ]; then
    echo "[*] TEARDOWN: Removing temporary resource..."
    run_gcloud compute networks delete "${NETWORK_NAME}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1580 Simulation and Coverage mapping complete."
