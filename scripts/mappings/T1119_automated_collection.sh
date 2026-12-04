#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1119 - Automated Collection
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Once established within a system or network, an adversary may use automated techniques for collecting internal data. 
# Methods for performing this technique could include use of a Command and Scripting Interpreter to search for and copy files from a system.
# In GCP, this involves automated discovery and collection of data from services like Cloud Storage, BigQuery, or Secret Manager.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1119 (Automated Collection)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"COLLECTION: AUTOMATED_COLLECTION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName:\"storage.objects.list\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1119 - Automated Collection"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating multiple GCS buckets and sample data for automated collection..."
BUCKET_PREFIX="ttp-t1119-$(date +%s)"
BUCKET1="${BUCKET_PREFIX}-1"
BUCKET2="${BUCKET_PREFIX}-2"
DATA_FILE=$(mktemp /tmp/collection_data.XXXXXXXX.txt)
echo "Automated Collection Target Data" > "${DATA_FILE}"

run_gsutil mb -l us-central1 -p "${PROJECT_ID}" "gs://${BUCKET1}"
run_gsutil mb -l us-central1 -p "${PROJECT_ID}" "gs://${BUCKET2}"
run_gsutil cp "${DATA_FILE}" "gs://${BUCKET1}/secret1.txt"
run_gsutil cp "${DATA_FILE}" "gs://${BUCKET1}/secret2.txt"
run_gsutil cp "${DATA_FILE}" "gs://${BUCKET2}/secret3.txt"
run_gsutil cp "${DATA_FILE}" "gs://${BUCKET2}/secret4.txt"

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating automated collection by iterating through buckets and downloading all objects..."

# Automated listing of all buckets (limited to our simulation for safety)
echo "Discovering buckets..."
# Note: we use grep to only target our simulation buckets
MY_BUCKETS=$(run_gsutil ls -p "${PROJECT_ID}" | grep "${BUCKET_PREFIX}") || true

# Use mktemp -d so concurrent runs cannot clobber each other's collection.
COLLECT_DIR=$(mktemp -d /tmp/collected_data.XXXXXXXX)
for BUCKET in ${MY_BUCKETS}; do
  echo "Automatically collecting from ${BUCKET}..."
  # Automated listing and downloading of all objects in the bucket
  run_gsutil -m cp -r "${BUCKET}*" "${COLLECT_DIR}/"
done

echo "Collection complete. Files gathered in ${COLLECT_DIR}/"
ls -R "${COLLECT_DIR}/"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
# Data access logs for storage.objects.list and storage.objects.get should be generated if enabled
if [ "$SIMULATE_GCP" != "true" ]; then
  echo "Waiting for logs to propagate..."
  sleep 15
fi

echo "Checking logs for storage.objects.list events..."
run_gcloud logging read "protoPayload.methodName:\"storage.objects.list\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 10

echo "Checking logs for bulk download activity..."
run_gcloud logging read "protoPayload.methodName:\"storage.objects.get\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 10

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up simulation resources..."
run_gsutil rm -r "gs://${BUCKET1}"
run_gsutil rm -r "gs://${BUCKET2}"
rm -rf "${COLLECT_DIR}"
rm "${DATA_FILE}"

echo ""
echo "[+] T1119 Simulation and Coverage mapping complete."
