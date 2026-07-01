#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1619 - Cloud Storage Object Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may enumerate objects in cloud storage infrastructure. Adversaries may use this information during automated discovery to shape follow-on behaviors, including requesting all or specific objects.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1619 (Cloud Storage Object Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/storage.publicAccessPrevention --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/storage.publicAccessPrevention not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: STORAGE DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName=\"storage.objects.list\"" --limit=5 --project ${PROJECT_ID} 2>/dev/null || echo "No storage.objects.list data access logs found."

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1619 - Cloud Storage Object Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary bucket and objects to discover..."
BUCKET_NAME="ttp-sim-t1619-$(date +%s)"
if run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    CREATED_BUCKET=true
    echo "test content 1" > ttp_sim_file1.txt
    echo "test content 2" > ttp_sim_file2.txt
    run_gcloud storage cp ttp_sim_file1.txt "gs://${BUCKET_NAME}/" --quiet
    run_gcloud storage cp ttp_sim_file2.txt "gs://${BUCKET_NAME}/" --quiet
    rm ttp_sim_file1.txt ttp_sim_file2.txt
else
    echo "[!] Failed to create bucket, simulation might fail."
    CREATED_BUCKET=false
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Cloud Storage Object Discovery..."

echo "Listing objects in the temporary bucket using 'ls'..."
run_gcloud storage ls "gs://${BUCKET_NAME}/**" --project "${PROJECT_ID}"

echo "Listing objects using 'objects list' with JSON format..."
run_gcloud storage objects list "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --format="json" --limit 5

# --- VALIDATION ---
echo "[*] VALIDATION: Checking for telemetry..."
echo "Waiting 10 seconds for potential log propagation..."
sleep 10
echo "Checking logs for storage.objects.list events..."
run_gcloud logging read "protoPayload.methodName:\"storage.objects.list\" AND resource.labels.bucket_name:\"${BUCKET_NAME}\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" || echo "No logs found (Data Access logs may be disabled)."

# --- TEARDOWN ---
if [ "$CREATED_BUCKET" = true ]; then
    echo "[*] TEARDOWN: Removing temporary resources..."
    run_gcloud storage rm -r "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1619 Simulation and Coverage mapping complete."
