#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1606.001 - Web Cookies
# Tactics: credential-access
# 
# Description:
# Adversaries may forge web cookies or use stolen session cookies to gain access to web applications 
# or Internet services. In GCP, this often translates to stealing and using OAuth2 access tokens 
# or session cookies that represent a user's authenticated session.
#
# This simulation demonstrates the use of an access token (representing a session credential) 
# to perform unauthorized discovery of GCP resources.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project 2>/dev/null)}"
if [[ -z "${PROJECT_ID}" ]]; then
    echo "Error: PROJECT_ID is not set. Please set PROJECT_SECURE or configure run_gcloud default project."
    exit 1
fi

SA_NAME="mitre-t1606-test-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "====================================================================="
echo "Active Simulation for T1606.001 (Web Cookies)..."
echo "Tactics: credential-access"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating a temporary Service Account to simulate a session..."
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="MITRE T1606 Test Account" \
    --project="${PROJECT_ID}"

echo "[*] Granting Viewer role to the service account..."
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" \
    --condition=None \
    --quiet > /dev/null

echo "[*] Granting Token Creator role to the current user to allow token generation..."
run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
    --member="user:$(run_gcloud config get-value account)" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --project="${PROJECT_ID}" \
    --quiet > /dev/null

echo "[*] Phase 1: Execution - Generating and using an access token (simulating session hijacking)..."

# Generate the access token using impersonation with retries for IAM propagation
MAX_RETRIES=5
RETRY_COUNT=0
ACCESS_TOKEN=""

while [[ -z "${ACCESS_TOKEN}" && ${RETRY_COUNT} -lt ${MAX_RETRIES} ]]; do
    echo "[*] Attempting to generate access token (Attempt $((RETRY_COUNT + 1))/${MAX_RETRIES})..."
    ACCESS_TOKEN=$(run_gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}" --project="${PROJECT_ID}" 2>/dev/null) || true
    
    if [[ -z "${ACCESS_TOKEN}" ]]; then
        RETRY_COUNT=$((RETRY_COUNT + 1))
        if [[ ${RETRY_COUNT} -lt ${MAX_RETRIES} ]]; then
            SLEEP_TIME=$((RETRY_COUNT * 20))
            echo "[!] Token generation failed. Retrying in ${SLEEP_TIME}s..."
            sim_sleep "${SLEEP_TIME}"
        fi
    fi
done

if [[ -z "${ACCESS_TOKEN}" ]]; then
    echo "[-] Error: Failed to generate access token after ${MAX_RETRIES} attempts."
    exit 1
fi

echo "[*] Successfully obtained 'stolen' session token."
echo "[*] Using the token to list storage buckets (unauthorized discovery)..."
# We use curl to directly use the token, bypassing standard run_gcloud auth flow to simulate external use.
run_cmd curl -s -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    "https://storage.googleapis.com/storage/v1/b?project=${PROJECT_ID}" | { grep -E "name|id" || echo "(no buckets visible to the stolen token)"; } | head -n 5


# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for 'stolen' credential usage..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# Wait for logs to propagate
echo "[*] Waiting for telemetry to propagate (20s)..."
sim_sleep 20

# We look for the service account's activity in Data Access logs (if enabled) or Admin Activity.
# Storage.buckets.list is an Admin Activity event in many cases.
LOG_QUERY="protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\""

echo "[*] Querying Cloud Logging for activity from ${SA_EMAIL}..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5

echo "[+] Active simulation execution and validation complete for T1606.001."
