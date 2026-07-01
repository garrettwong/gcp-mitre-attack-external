#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1528 - Steal Application Access Token
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries can steal application access tokens as a means of acquiring credentials to access remote systems and resources.
# In GCP, this often involves stealing OAuth2 access tokens from metadata servers, environment variables, or application configuration files.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1528 (Steal Application Access Token)..."
echo "Tactics: credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Disabling service account key creation is a common prevention measure for credential theft
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"CREDENTIAL_ACCESS: STEAL_ACCESS_TOKEN\"" \
    --limit=5 2>/dev/null || echo "No SCC findings found or error."
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Look for service account token creation or usage from unusual sources
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.v1.IAMPolicy.SetIamPolicy\"" --limit=5 --project "${PROJECT_ID}" --format="table(timestamp, protoPayload.methodName)"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1528 - Steal Application Access Token"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Service Account to simulate token theft..."
SA_NAME="ttp-sim-t1528-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

if run_gcloud iam service-accounts create "${SA_NAME}" --display-name="T1528 Simulation SA" --project "${PROJECT_ID}"; then
    CREATED_SA=true
    echo "[+] Created Service Account: ${SA_EMAIL}"
    
    # Wait for SA to be globally available before adding bindings
    echo "[*] Waiting 10 seconds for Service Account to propagate..."
    sleep 10
    
    # Assign a minimal role to the SA so it's "useful"
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null

    # Grant the current user the ability to impersonate the SA (to simulate token theft)
    CURRENT_USER=$(run_gcloud config get-value account)
    echo "[*] Granting ${CURRENT_USER} 'Service Account Token Creator' on ${SA_EMAIL}..."
    run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
        --member="user:${CURRENT_USER}" \
        --role="roles/iam.serviceAccountTokenCreator" --project "${PROJECT_ID}" --quiet > /dev/null
    
    # Wait for IAM propagation
    echo "[*] Waiting 10 seconds for IAM propagation..."
    sleep 10
else
    echo "[!] Failed to create Service Account, aborting simulation."
    exit 1
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating token theft and usage..."

# Simulation Part 1: Generating an access token for the service account
# In a real attack, the adversary might steal this from a compromised instance's metadata server
# or by finding a leaked key. Here we simulate the "acquisition" by generating one.
echo "[*] Generating an OAuth2 access token for the Service Account..."
MAX_RETRIES=6
RETRY_COUNT=0
TOKEN_OUTPUT=""
TOKEN=""

while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    TOKEN_OUTPUT=$(run_gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}" --quiet 2>&1)
    if [ $? -eq 0 ]; then
        # Filter out warnings from impersonation
        TOKEN=$(echo "${TOKEN_OUTPUT}" | grep -v "WARNING" | tr -d '\n\r')
        if [ -n "${TOKEN}" ]; then
            break
        fi
    else
        echo "[*] Token generation failed, waiting for IAM propagation... (Attempt $((RETRY_COUNT+1))/$MAX_RETRIES)"
        RETRY_COUNT=$((RETRY_COUNT+1))
        if [ $RETRY_COUNT -lt $MAX_RETRIES ]; then
            sleep 10
        fi
    fi
done

if [ -z "${TOKEN}" ]; then
    echo "[!] Failed to generate token after $MAX_RETRIES attempts. Error: ${TOKEN_OUTPUT}"
else
    # Clean the token just in case
    TOKEN=$(echo "${TOKEN}" | tr -d '\n\r')
    echo "[+] Successfully 'stole' (generated via impersonation) an access token."
    
    # Simulation Part 2: Using the stolen token to access GCP resources
    # This simulates an adversary using the token from outside the environment or from a different context.
    echo "[*] Using the 'stolen' token to list project resources (simulating unauthorized use)..."
    # Capture both stdout (for status code) and stderr (for error message)
    CURL_OUT=$(curl -v -s -w "%{http_code}" -o /dev/null \
        -H "Authorization: Bearer ${TOKEN}" \
        "https://compute.googleapis.com/compute/v1/projects/${PROJECT_ID}/zones" 2>&1)
    RESPONSE=$(echo "${CURL_OUT}" | tail -n 1)
    
    if [ "${RESPONSE}" == "200" ]; then
        echo "[+] Token usage successful: Accessed Compute Engine API (HTTP 200)."
    else
        echo "[!] Token usage failed with HTTP status: ${RESPONSE}"
        echo "[*] Curl Debug Output: ${CURL_OUT}"
    fi
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "Checking logs for Service Account impersonation (token generation)..."
run_gcloud logging read "protoPayload.methodName=\"google.iam.credentials.v1.IAMCredentials.GenerateAccessToken\" AND protoPayload.request.name=\"projects/-/serviceAccounts/${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "Checking logs for API calls made using the SA (token usage)..."
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\" AND protoPayload.methodName=\"google.compute.v1.Zones.List\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
if [ "$CREATED_SA" = true ]; then
    echo "[*] TEARDOWN: Removing temporary Service Account..."
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1528 Simulation and Coverage mapping complete."
