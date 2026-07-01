#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1526 - Cloud Service Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to enumerate cloud services, endpoints, and other resources to identify potential targets for further exploitation.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1526 (Cloud Service Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/serviceuser.services --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/serviceuser.services not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: SERVICE DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.api.serviceusage.v1.ServiceUsage.ListServices\" OR protoPayload.methodName=\"google.compute.v1.Instances.List\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1526 - Cloud Service Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary resource to discover (Cloud Storage Bucket)..."
BUCKET_NAME="ttp-sim-t1526-$(date +%s)"
if run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    CREATED_BUCKET=true
else
    echo "[!] Failed to create bucket, proceeding with existing resources."
    CREATED_BUCKET=false
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Cloud Service Discovery..."

echo "Listing enabled services in the project..."
run_gcloud services list --enabled --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing compute instances..."
run_gcloud compute instances list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing storage buckets..."
run_gcloud storage buckets list --project "${PROJECT_ID}" --limit 10 --quiet

echo "Listing Cloud Functions..."
run_gcloud functions list --project "${PROJECT_ID}" --limit 10 --quiet || echo "Skipping Cloud Functions (API might not be enabled)."

echo "Listing Cloud Run services..."
run_gcloud run services list --project "${PROJECT_ID}" --limit 10 --quiet || echo "Skipping Cloud Run (API might not be enabled)."

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent Service Discovery events..."
# Looking for ListServices, buckets.list, and also the bucket creation which is a side effect of setup
run_gcloud logging read "protoPayload.methodName:(\"ListServices\" OR \"storage.buckets.list\" OR \"compute.instances.list\" OR \"storage.buckets.create\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
if [ "$CREATED_BUCKET" = true ]; then
    echo "[*] TEARDOWN: Removing temporary resource..."
    run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1526 Simulation and Coverage mapping complete."
