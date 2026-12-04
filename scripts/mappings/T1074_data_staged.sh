#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1074 - Data Staged
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may stage collected data in a central location or directory prior to exfiltration.
# In GCP, this often involves moving discovered data to a central GCS bucket or a local directory on a compromised instance.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1074 (Data Staged)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"COLLECTION: DATA_STAGED\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"storage.objects.create\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1074 - Data Staged"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket and sensitive data..."
STAGING_BUCKET="ttp-staging-$(date +%s)-$(cat /dev/urandom | LC_ALL=C tr -dc 'a-z0-9' | head -c 6)"
DATA_FILE=$(mktemp /tmp/sensitive_data.XXXXXXXX.txt)
echo "Sensitive Data: Credit Card Numbers, API Keys" > "${DATA_FILE}"

# Use run_gsutil to create bucket
run_gsutil mb -p "${PROJECT_ID}" "gs://${STAGING_BUCKET}"

# --- EXECUTION ---
echo "[*] EXECUTION: Staging data to GCS bucket..."
run_gsutil cp "${DATA_FILE}" "gs://${STAGING_BUCKET}/staged_data.txt"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying staged data and telemetry..."
# Verify file exists
run_gsutil ls "gs://${STAGING_BUCKET}/staged_data.txt"

# Check logs (with a small sleep if not in simulation mode)
if [ "$SIMULATE_GCP" != "true" ]; then
  echo "Waiting for logs to propagate..."
  sleep 10
fi

echo "Checking logs for storage.objects.create events..."
run_gcloud logging read "protoPayload.methodName:\"storage.objects.create\" AND resource.labels.bucket_name=\"${STAGING_BUCKET}\"" \
    --project "${PROJECT_ID}" --limit 5

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up..."
run_gsutil rm -r "gs://${STAGING_BUCKET}"
rm "${DATA_FILE}"

echo ""
echo "[+] T1074 Simulation and Coverage mapping complete."
