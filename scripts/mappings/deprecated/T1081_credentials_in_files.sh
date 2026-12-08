#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1081 - Credentials in Files
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may search local file systems and remote file shares for files containing passwords. 
# In GCP, this often involves searching for service account keys, configuration files, 
# or credentials stored in Cloud Storage buckets or Compute Engine metadata.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
SERVICE_ACCOUNT_NAME="t1081-simulation-sa"
BUCKET_NAME="t1081-simulation-bucket-${PROJECT_ID}"
KEY_FILE="sa-key.json"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1081 (Credentials in Files)..."
echo "Tactics: credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# iam.disableServiceAccountKeyCreation prevents creation of user-managed keys
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."
# storage.publicAccessPrevention prevents public access to buckets
run_gcloud org-policies describe constraints/storage.publicAccessPrevention --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"CREDENTIAL_EXPOSURE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"google.iam.admin.v1.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1081 - Credentials in Files"
echo "====================================================================="

# --- SETUP ---
echo "[*] PHASE 0: SETUP - Creating service account and bucket..."
run_gcloud iam service-accounts create "${SERVICE_ACCOUNT_NAME}" --display-name="T1081 Simulation SA" --project="${PROJECT_ID}" --quiet

# Cleanup trap
cleanup() {
    echo ""
    echo "[*] PHASE 3: TEARDOWN - Cleaning up resources..."
    run_gsutil rm gs://"${BUCKET_NAME}"/"${KEY_FILE}" 2>/dev/null || true
    run_gsutil rb gs://"${BUCKET_NAME}" 2>/dev/null || true
    run_gcloud iam service-accounts delete "${SERVICE_ACCOUNT_NAME}"@"${PROJECT_ID}".iam.gserviceaccount.com --project="${PROJECT_ID}" 2>/dev/null || true
    rm -f "${KEY_FILE}"
}
trap cleanup EXIT

# Create a bucket
run_gsutil mb -p "${PROJECT_ID}" gs://"${BUCKET_NAME}"

# Create a service account key (this is the "credential in a file" we will "discover")
echo "[*] Creating service account key..."
run_gcloud iam service-accounts keys create "${KEY_FILE}" --iam-account="${SERVICE_ACCOUNT_NAME}"@"${PROJECT_ID}".iam.gserviceaccount.com --project="${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] PHASE 1: EXECUTION - Uploading credential to bucket and then 'discovering' it..."
# Upload the key to a bucket (simulating putting credentials in a remote file share/bucket)
run_gsutil cp "${KEY_FILE}" gs://"${BUCKET_NAME}"/"${KEY_FILE}"

# Simulate discovery by listing objects in the bucket
echo "[*] Searching for credentials in bucket (simulating discovery)..."
run_gsutil ls gs://"${BUCKET_NAME}"/*.json

# --- VALIDATION ---
echo "[*] PHASE 2: VALIDATION - Checking Cloud Audit Logs for telemetry..."
# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
sim_sleep 15

# Look for bucket access and object creation
LOG_QUERY="protoPayload.resourceName:\"projects/_/buckets/${BUCKET_NAME}/objects/${KEY_FILE}\""

echo "[*] Querying Cloud Logging for access to ${KEY_FILE}..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5 --format="table(protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, timestamp)"

echo ""
echo "[+] T1081 Simulation and Coverage mapping complete."
