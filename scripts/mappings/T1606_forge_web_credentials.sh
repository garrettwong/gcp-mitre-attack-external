#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1606 - Forge Web Credentials
# Tactics: credential-access
# 
# Description:
# Adversaries may forge credential materials that can be used to gain access to web applications or 
# Internet services. In GCP, this includes generating OIDC Identity Tokens or Access Tokens 
# via Service Account impersonation. These tokens are web credentials (JWTs or Bearer tokens) 
# that provide access to Google APIs and third-party services.
#
# This simulation demonstrates an adversary with Service Account impersonation privileges 
# generating an OIDC Identity Token to "forge" a web credential for unauthorized access.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project 2>/dev/null)}"
if [[ -z "${PROJECT_ID}" ]]; then
    echo "Error: PROJECT_ID is not set. Please set PROJECT_SECURE or configure run_gcloud default project."
    exit 1
fi

SA_NAME="mitre-t1606-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "====================================================================="
echo "Active Simulation for T1606 (Forge Web Credentials - OIDC Tokens)..."
echo "Tactics: credential-access"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up resources..."
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" || true
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating a temporary Service Account..."
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="MITRE T1606 Test Account" \
    --project="${PROJECT_ID}"

echo "[*] Granting Token Creator role to the current user..."
CURRENT_USER=$(run_gcloud config get-value account)
run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
    --member="user:${CURRENT_USER}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --project="${PROJECT_ID}" \
    --quiet > /dev/null

# 1. Execution - Forging an Identity Token
echo "[*] Phase 1: Execution - Generating an OIDC Identity Token (Forging a Web Credential)..."

# Robust retry loop for impersonation-based token generation
MAX_RETRIES=8
ID_TOKEN=""
for ((i=1; i<=MAX_RETRIES; i++)); do
    echo "[*] Attempting to generate Identity Token (Attempt $i/$MAX_RETRIES)..."
    # We use auth print-identity-token as a common way to get an OIDC JWT.
    ID_TOKEN=$(run_gcloud auth print-identity-token --impersonate-service-account="${SA_EMAIL}" --audiences="https://example.com" 2>/dev/null) || true
    
    if [[ -n "${ID_TOKEN}" ]]; then
        break
    fi
    
    SLEEP_TIME=$((i * 15))
    echo "[!] Token generation failed (likely IAM propagation). Retrying in ${SLEEP_TIME}s..."
    sim_sleep "${SLEEP_TIME}"
done

if [[ -z "${ID_TOKEN}" ]]; then
    echo "[-] Error: Failed to generate Identity Token after multiple attempts."
    exit 1
fi

echo "[*] Identity Token successfully generated (Credential Forged)."
echo "[*] ID Token (first 50 chars): ${ID_TOKEN:0:50}..."

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for token generation activity..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
echo "[*] Waiting for telemetry to propagate (30s)..."
sim_sleep 30

# The method for generating an ID token via impersonation is often 'GenerateIdToken'
LOG_QUERY="protoPayload.authenticationInfo.principalEmail:\"${CURRENT_USER}\" AND protoPayload.methodName:\"GenerateIdToken\""

echo "[*] Querying Cloud Logging for 'GenerateIdToken' activity..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=5 --format="table(timestamp, protoPayload.methodName, protoPayload.resourceName)"

if run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=1 | grep -qi "GenerateIdToken"; then
    echo "[+] SUCCESS: Telemetry found for forged web credential (OIDC JWT) activity."
else
    echo "[-] WARNING: Telemetry not found. Check if Data Access logs are enabled for IAM."
fi

echo "[+] Active simulation execution and validation complete for T1606."
