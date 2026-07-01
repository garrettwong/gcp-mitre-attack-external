#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1530 - Data from Cloud Storage
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may access data from cloud storage.
# 
# Many IaaS providers offer solutions for online data object storage such as Google Cloud Storage.
# Adversaries may use these services to store and then exfiltrate data.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1530 (Data from Cloud Storage)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
echo "Checking for uniform bucket-level access policy..."
run_gcloud org-policies describe constraints/storage.uniformBucketLevelAccess --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/storage.uniformBucketLevelAccess not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"COLLECTION: CLOUD STORAGE\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Data access logs need to be enabled for storage.objects.get to show up in audit logs usually.
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.serviceName=\"storage.googleapis.com\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1530 - Data from Cloud Storage"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary bucket and data..."
BUCKET_NAME="ttp-sim-t1530-$(date +%s)"
TEMP_FILE="secret_data.txt"
echo "This is some sensitive data for T1530 simulation." > "${TEMP_FILE}"

if run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    echo "Uploading sensitive data to gs://${BUCKET_NAME}/${TEMP_FILE}..."
    run_gcloud storage cp "${TEMP_FILE}" "gs://${BUCKET_NAME}/${TEMP_FILE}" --quiet
    CREATED_RESOURCES=true
else
    echo "[!] Failed to create bucket, simulation may fail."
    CREATED_RESOURCES=false
fi

# --- EXECUTION ---
if [ "$CREATED_RESOURCES" = true ]; then
    echo "[*] EXECUTION: Accessing data from Cloud Storage (Simulation)..."
    
    echo "Listing objects in the bucket..."
    run_gcloud storage ls "gs://${BUCKET_NAME}" --quiet

    echo "Reading (Downloading) the sensitive file..."
    run_gcloud storage cp "gs://${BUCKET_NAME}/${TEMP_FILE}" "downloaded_secret.txt" --quiet
    
    echo "Content of downloaded file:"
    cat "downloaded_secret.txt"
else
    echo "[!] Skipping execution as setup failed."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Note: storage.objects.get (Data Access) logs must be enabled in the project to see read events."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent storage activity..."
run_gcloud logging read "resource.type=\"gcs_bucket\" AND (protoPayload.methodName:\"storage.objects.get\" OR protoPayload.methodName:\"storage.objects.list\" OR protoPayload.methodName:\"storage.buckets.create\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_RESOURCES" = true ]; then
    run_gcloud storage rm "gs://${BUCKET_NAME}/${TEMP_FILE}" --quiet
    run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --quiet
fi
rm -f "${TEMP_FILE}" "downloaded_secret.txt"

echo ""
echo "[+] T1530 Simulation and Coverage mapping complete."
