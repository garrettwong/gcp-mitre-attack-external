#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1550.001 - Application Access Token
# Tactics: lateral-movement
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may use stolen application access tokens to bypass the typical authentication process and access restricted accounts, information, or services on remote systems. 
# In GCP, this involves using OAuth2 access tokens (stolen or leaked) to interact with the GCP APIs as the compromised identity.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1550.001 (Application Access Token)..."
echo "Tactics: lateral-movement"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"LATERAL_MOVEMENT: APPLICATION_ACCESS_TOKEN\"" \
    --limit=5 2>/dev/null || echo "No SCC findings found or error."
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry (Token Generation/Usage)..."
# Look for GenerateAccessToken which is a key event for application token acquisition/use
run_gcloud logging read "protoPayload.methodName=\"GenerateAccessToken\"" --limit 5 --project "${PROJECT_ID}" --format="table(timestamp, protoPayload.methodName, protoPayload.request.name)" 2>/dev/null || echo "No GenerateAccessToken logs found (requires Data Access logs for iamcredentials.googleapis.com)."

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1550.001 - Use Application Access Token"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Service Account to simulate token usage..."
SA_NAME="ttp-sim-t1550-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

if run_gcloud iam service-accounts create "${SA_NAME}" --display-name="T1550.001 Simulation SA" --project "${PROJECT_ID}"; then
    CREATED_SA=true
    echo "[+] Created Service Account: ${SA_EMAIL}"
    
    echo "[*] Waiting 10 seconds for Service Account to propagate..."
    sleep 10
    
    # Assign a minimal role to the SA
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null

    # Grant the current user the ability to impersonate the SA
    CURRENT_USER=$(run_gcloud config get-value account)
    echo "[*] Granting ${CURRENT_USER} 'Service Account Token Creator' on ${SA_EMAIL}..."
    run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
        --member="user:${CURRENT_USER}" \
        --role="roles/iam.serviceAccountTokenCreator" --project "${PROJECT_ID}" --quiet > /dev/null
    
    echo "[*] Waiting 10 seconds for IAM propagation..."
    sleep 10
else
    echo "[!] Failed to create Service Account, aborting simulation."
    exit 1
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Generating and using the application access token..."

MAX_RETRIES=12
RETRY_COUNT=0
TOKEN=""

while [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ]; do
    echo "[*] Attempting to generate access token... (Attempt $((RETRY_COUNT+1))/$MAX_RETRIES)"
    # We use impersonation to simulate the acquisition of a valid application access token
    TOKEN=$(run_gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}" --quiet 2>/dev/null | tr -d '\n\r') || true
    if [ -n "${TOKEN}" ] && [[ ! "${TOKEN}" =~ "ERROR" ]]; then
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ] && sleep 10
done

if [ -z "${TOKEN}" ]; then
    echo "[!] Failed to generate token. This might be due to IAM propagation delays."
else
    echo "[+] Successfully acquired application access token for ${SA_EMAIL}."
    
    echo "[*] Using the token to list project zones (simulating unauthorized T1550.001 usage)..."
    CURL_OUT=$(curl -s -w "\n%{http_code}" \
        -H "Authorization: Bearer ${TOKEN}" \
        "https://compute.googleapis.com/compute/v1/projects/${PROJECT_ID}/zones?maxResults=1")
    
    HTTP_STATUS=$(echo "${CURL_OUT}" | tail -n 1)
    if [ "${HTTP_STATUS}" == "200" ]; then
        echo "[+] Token usage successful: Accessed Compute Engine API (HTTP 200)."
    else
        echo "[!] Token usage failed with HTTP status: ${HTTP_STATUS}"
        echo "[*] Response: $(echo "${CURL_OUT}" | head -n -1)"
    fi
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "[*] Checking logs for Token Generation (GenerateAccessToken)..."
run_gcloud logging read "protoPayload.methodName=\"GenerateAccessToken\" AND resource.labels.email_id=\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "[*] Checking logs for Token Usage (Compute API calls as SA)..."
echo "Note: Usage logs for Metadata Read operations (like listing zones) require 'Data Access' logs to be enabled."
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.serviceName)"

# --- TEARDOWN ---
if [ "$CREATED_SA" = true ]; then
    echo "[*] TEARDOWN: Cleaning up temporary resources..."
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None > /dev/null
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
fi

echo ""
echo "[+] T1550.001 Simulation and Coverage mapping complete."
