#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1552.001 - Credentials In Files
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. 
# These can be files created by users to store their own credentials, shared credentials, or application-specific 
# configuration files like .env, secrets.json, or service account keys.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
LOCATION="us-east1"
BUCKET_NAME="ttp-sim-t1552-001-$(date +%s)"
SECRET_FILE_1=".env"
SECRET_FILE_2="secrets.json"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1552.001 (Credentials In Files)..."
echo "Tactics: credential-access"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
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
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName:\"storage.objects.get\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1552.001 - Credentials in Files"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket and uploading 'sensitive' files..."
# Create bucket
run_gcloud storage buckets create "gs://${BUCKET_NAME}" --location="${LOCATION}" --project="${PROJECT_ID}"

# Create dummy credential files
echo "DB_PASSWORD=super-secret-password" > "${SECRET_FILE_1}"
echo '{"api_key": "12345-ABCDE", "service_account": "dummy@example.com"}' > "${SECRET_FILE_2}"

# Upload files to bucket
run_gcloud storage cp "${SECRET_FILE_1}" "gs://${BUCKET_NAME}/${SECRET_FILE_1}"
run_gcloud storage cp "${SECRET_FILE_2}" "gs://${BUCKET_NAME}/${SECRET_FILE_2}"

# Cleanup trap
cleanup() {
    echo ""
    echo "[*] TEARDOWN: Cleaning up resources..."
    run_gcloud storage rm -r "gs://${BUCKET_NAME}" --quiet 2>/dev/null || true
    rm -f "${SECRET_FILE_1}" "${SECRET_FILE_2}"
}
trap cleanup EXIT

# --- EXECUTION ---
echo "[*] EXECUTION: Searching for and reading credentials in files..."
# Simulate an adversary searching for common credential file patterns
echo "Searching for .env files..."
run_gcloud storage ls "gs://${BUCKET_NAME}/**/.env"

echo "Searching for JSON files that might be service account keys..."
run_gcloud storage ls "gs://${BUCKET_NAME}/**/*.json"

# Simulate reading/downloading the files
echo "Reading credential file content..."
run_gcloud storage cat "gs://${BUCKET_NAME}/${SECRET_FILE_1}"
run_gcloud storage cat "gs://${BUCKET_NAME}/${SECRET_FILE_2}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for access to sensitive files..."
run_gcloud logging read "protoPayload.resourceName:\"projects/_/buckets/${BUCKET_NAME}/objects/${SECRET_FILE_1}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo ""
echo "[+] T1552.001 Simulation and Coverage mapping complete."
