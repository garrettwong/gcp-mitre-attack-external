#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1082 - System Information Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may attempt to get detailed information about the operating system 
# and hardware, including version, patches, hotfixes, service packs, and architecture. 
# In GCP, this involves discovering VM instance details, project configurations, 
# and available resources.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1082 (System Information Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: SYSTEM_INFO\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"v1.compute.instances.list\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1082 - System Information Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] Phase 0: Setup - Creating a temporary service account for simulation..."
SA_NAME="ttp-sim-t1082-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Removing temporary service account..."
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet || true
}
trap cleanup EXIT

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1082" \
    --project "${PROJECT_ID}"

# Give IAM a few seconds to propagate
sleep 5

# --- EXECUTION ---
echo "[*] Phase 1: Execution - Performing System Information Discovery..."

echo "[*] Listing GCE instances to discover environment..."
run_gcloud compute instances list --project "${PROJECT_ID}" --limit 5

echo "[*] Describing project information..."
run_gcloud projects describe "${PROJECT_ID}"

echo "[*] Listing compute zones and regions..."
run_gcloud compute zones list --project "${PROJECT_ID}" --limit 5
run_gcloud compute regions list --project "${PROJECT_ID}" --limit 5

echo "[*] Discovering machine types (hardware info)..."
run_gcloud compute machine-types list --project "${PROJECT_ID}" --limit 5

# --- VALIDATION ---
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for discovery telemetry..."
# Note: Discovery actions like 'list' and 'get' are often in Data Access logs, 
# which might not be enabled by default. 
sleep 15

# Querying for Projects.Get which is often logged in Activity logs when project-info is described
LOG_QUERY="protoPayload.methodName:\"v1.compute.projects.get\" OR protoPayload.methodName:\"google.compute.v1.Projects.Get\""
echo "[*] Querying Cloud Logging for Projects.Get..."
run_gcloud logging read "${LOG_QUERY}" --project "${PROJECT_ID}" --limit 5

echo ""
echo "[+] T1082 Simulation and Coverage mapping complete."
