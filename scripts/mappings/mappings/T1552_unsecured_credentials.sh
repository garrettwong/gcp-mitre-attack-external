#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# ssh-keygen is called directly below (host-side key generation).
require_cmd ssh-keygen
# MITRE ATT&CK Mapping Script
# Technique: T1552 - Unsecured Credentials
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may search compromised systems to find and obtain insecurely stored credentials. 
# This simulation specifically focuses on T1552.004 - Private Keys.
# Adversaries may search for private key files to gain access to other systems or resources.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
LOCATION="us-east1"
BUCKET_NAME="ttp-sim-t1552-$(date +%s)"
KEY_FILE="dummy_rsa_key.pem"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1552 (Unsecured Credentials)..."
echo "Sub-technique: T1552.004 (Private Keys)"
echo "Tactics: credential-access"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="category=\"CREDENTIAL_EXPOSURE\" OR category=\"SECRET_EXPOSURE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName:\"storage.objects.get\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1552.004 - Private Keys Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket and uploading a dummy private key..."
run_gcloud storage buckets create "gs://${BUCKET_NAME}" --location="${LOCATION}" --project="${PROJECT_ID}"

# Create a dummy RSA private key
ssh-keygen -t rsa -b 2048 -f "${KEY_FILE}" -N "" -q
echo "[*] Dummy private key created: ${KEY_FILE}"

# Upload key to bucket
run_gcloud storage cp "${KEY_FILE}" "gs://${BUCKET_NAME}/${KEY_FILE}"

# Cleanup trap
cleanup() {
    echo ""
    echo "[*] TEARDOWN: Cleaning up resources..."
    run_gcloud storage rm -r "gs://${BUCKET_NAME}" 2>/dev/null || true
    rm -f "${KEY_FILE}" "${KEY_FILE}.pub"
}
trap cleanup EXIT

# --- EXECUTION ---
echo "[*] EXECUTION: Searching for and reading private keys..."
# Simulate an adversary searching for .pem files
echo "Searching for .pem files in bucket..."
run_gcloud storage ls "gs://${BUCKET_NAME}/**/*.pem"

# Simulate reading/downloading the private key
echo "Reading private key content..."
run_gcloud storage cat "gs://${BUCKET_NAME}/${KEY_FILE}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 10 seconds for logs to propagate..."
sleep 10
echo "Checking logs for access to the private key file..."
run_gcloud logging read "protoPayload.resourceName:\"projects/_/buckets/${BUCKET_NAME}/objects/${KEY_FILE}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo ""
echo "[+] T1552 Simulation complete."
