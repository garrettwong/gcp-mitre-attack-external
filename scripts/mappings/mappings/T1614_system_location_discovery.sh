#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1614 - System Location Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may gather information in an attempt to calculate the geographical location of a victim host. 
# Adversaries may use the information from System Location Discovery to tailor their capabilities 
# to that specific location or to ensure their capabilities are only executed in certain regions.
# In cloud environments, adversaries may use the Cloud Instance Metadata Service (IMDS) 
# to find the location of the instance, such as its region and availability zone.
# They may also use cloud APIs to enumerate regions and zones available in the project.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1614 (System Location Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.restrictPrivilegedConfig --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/compute.restrictPrivilegedConfig not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: SYSTEM LOCATION DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"compute.zones.list\" OR protoPayload.methodName:\"compute.regions.list\" OR protoPayload.methodName:\"compute.projects.get\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1614 - System Location Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Ensuring Compute API is enabled..."
run_gcloud services enable compute.googleapis.com --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing System Location Discovery..."

echo "Querying project-level default region and zone (Simulates discovery of project location)..."
run_gcloud compute project-info describe --project "${PROJECT_ID}" --format="json(commonInstanceMetadata,defaultServiceAccount)"

echo "Listing compute zones (Simulates enumeration of possible locations)..."
run_gcloud compute zones list --project "${PROJECT_ID}" --limit 5 --quiet

echo "Listing compute regions (Simulates enumeration of possible locations)..."
run_gcloud compute regions list --project "${PROJECT_ID}" --limit 5 --quiet

# Note: In a real scenario on a VM, an adversary would run:
# curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/zone
echo "[*] (Note: IMDS queries are typically performed from within a GCE instance and do not always generate Cloud Audit Logs by default)"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent System Location Discovery events..."
# Note: 'compute.projects.get' is often logged as an activity. 
# List operations usually require Data Access logs to be enabled.
run_gcloud logging read "protoPayload.methodName:(\"compute.zones.list\" OR \"compute.regions.list\" OR \"v1.compute.projects.get\" OR \"v1.compute.projects.list\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: No temporary resources to remove for this TTP."

echo ""
echo "[+] T1614 Simulation and Coverage mapping complete."
