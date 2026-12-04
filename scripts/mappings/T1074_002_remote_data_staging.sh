#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1074.002 - Remote Data Staging
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may stage data collected from multiple systems in a central location or directory on one system prior to Exfiltration. 
# Data may be kept in separate files or combined into one file through techniques like archiving or encryption.
# In GCP, this can manifest as staging data in a centralized Cloud Storage bucket or a specific directory on a compromised VM.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1074.002 (Remote Data Staging)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/storage.publicAccessPrevention --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"COLLECTION: STORAGE_STAGING\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName=\"storage.objects.copy\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1074.002 - Remote Data Staging"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating source and staging buckets..."
RANDOM_ID=$(LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom | head -c 6)
SOURCE_BUCKET="ttp-source-${RANDOM_ID}-${PROJECT_ID}"
STAGING_BUCKET="ttp-staging-${RANDOM_ID}-${PROJECT_ID}"

run_gcloud storage buckets create "gs://${SOURCE_BUCKET}" --project "${PROJECT_ID}" --location=us-east1
run_gcloud storage buckets create "gs://${STAGING_BUCKET}" --project "${PROJECT_ID}" --location=us-east1

echo "Creating 'sensitive' data file..."
echo "Credit Card Numbers, SSNs, and Secret Keys" > sensitive_data.txt
run_gcloud storage cp sensitive_data.txt "gs://${SOURCE_BUCKET}/" --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Staging data from source to central staging bucket..."
run_gcloud storage cp "gs://${SOURCE_BUCKET}/sensitive_data.txt" "gs://${STAGING_BUCKET}/staged_data.txt" --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying data staging and telemetry..."
if run_gcloud storage ls "gs://${STAGING_BUCKET}/staged_data.txt" --project "${PROJECT_ID}"; then
    echo "[+] SUCCESS: Data successfully staged in central repository."
else
    echo "[-] FAILURE: Data staging failed."
fi

echo "Checking audit logs for storage.objects.copy or storage.objects.insert..."
sleep 15
run_gcloud logging read "resource.type=\"gcs_bucket\" AND (protoPayload.methodName=\"storage.objects.copy\" OR protoPayload.methodName=\"storage.objects.insert\") AND resource.labels.bucket_name=\"${STAGING_BUCKET}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up buckets and files..."
run_gcloud storage rm "gs://${SOURCE_BUCKET}/sensitive_data.txt" --project "${PROJECT_ID}"
run_gcloud storage rm "gs://${STAGING_BUCKET}/staged_data.txt" --project "${PROJECT_ID}"
run_gcloud storage buckets delete "gs://${SOURCE_BUCKET}" --project "${PROJECT_ID}"
run_gcloud storage buckets delete "gs://${STAGING_BUCKET}" --project "${PROJECT_ID}"
rm sensitive_data.txt

echo ""
echo "[+] T1074.002 Simulation and Coverage mapping complete."
