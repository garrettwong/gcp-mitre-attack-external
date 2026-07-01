#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1550.004 - Web Session Cookie
# Tactics: lateral-movement
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries can use stolen session cookies to authenticate to web applications and services. 
# This technique bypasses some multi-factor authentication protocols since the session is already authenticated.
# In GCP, this often relates to Identity-Aware Proxy (IAP) sessions or GCP Console session cookies.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1550.004 (Web Session Cookie)..."
echo "Tactics: lateral-movement"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Sessions are often protected by Session Length controls or IAP policies.
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  # Look for session-related or anomaly findings
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"LATERAL_MOVEMENT: SESSION_HIJACKING\"" \
    --limit=5 2>/dev/null || echo "No SCC findings found for SESSION_HIJACKING."
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry (ID Token Generation)..."
# Generating an ID Token is the programmatic equivalent of establishing a web session for IAP.
run_gcloud logging read "protoPayload.methodName=\"GenerateIdToken\"" --limit 5 --project "${PROJECT_ID}" --format="table(timestamp, protoPayload.methodName, protoPayload.request.name)" 2>/dev/null || echo "No GenerateIdToken logs found (requires Data Access logs for iamcredentials.googleapis.com)."

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1550.004 - Use Web Session Cookie (ID Token)"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Service Account to simulate session token usage..."
SA_NAME="ttp-sim-t1550-004-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

if run_gcloud iam service-accounts create "${SA_NAME}" --display-name="T1550.004 Simulation SA" --project "${PROJECT_ID}"; then
    CREATED_SA=true
    echo "[+] Created Service Account: ${SA_EMAIL}"
    
    echo "[*] Waiting 10 seconds for Service Account to propagate..."
    sleep 10
    
    # Assign a minimal role to the SA (e.g., IAP accessor role if we were targeting IAP)
    # For simulation, we'll use a generic role that shows up in logs.
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null

    # Grant the current user the ability to generate ID tokens for the SA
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
echo "[*] EXECUTION: Generating and using an OIDC ID Token (simulating session cookie usage)..."

MAX_RETRIES=12
RETRY_COUNT=0
ID_TOKEN=""

while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    echo "[*] Attempting to generate ID token... (Attempt $((RETRY_COUNT+1))/$MAX_RETRIES)"
    # We use impersonation to generate an ID token, which is the programmatic version of a web session cookie for IAP-protected resources.
    ID_TOKEN=$(run_gcloud auth print-identity-token --impersonate-service-account="${SA_EMAIL}" --include-email --quiet 2>/dev/null | tr -d '\n\r')
    if [ -n "${ID_TOKEN}" ] && [[ ! "${ID_TOKEN}" =~ "ERROR" ]]; then
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    [ $RETRY_COUNT -lt $MAX_RETRIES ] && sleep 10
done

if [ -z "${ID_TOKEN}" ]; then
    echo "[!] Failed to generate ID token. This might be due to IAM propagation delays."
else
    echo "[+] Successfully acquired ID token for ${SA_EMAIL}."
    
    # In a real T1550.004 attack, the adversary would use the cookie to access a web app.
    # Here we use the ID token to call a Google endpoint that can validate it, or simply demonstrate its use in a header.
    echo "[*] Using the ID token in an Authorization header (simulating session cookie usage)..."
    # We'll use a public-ish endpoint that might reflect the identity or just acknowledge the token.
    # oauth2.googleapis.com/tokeninfo is good for validation.
    CURL_OUT=$(curl -s -w "\n%{http_code}" \
        "https://oauth2.googleapis.com/tokeninfo?id_token=${ID_TOKEN}")
    
    HTTP_STATUS=$(echo "${CURL_OUT}" | tail -n 1)
    if [ "${HTTP_STATUS}" == "200" ]; then
        echo "[+] ID Token usage successful: Validated token with Google OAuth2 API (HTTP 200)."
        echo "[*] Token Info: $(echo "${CURL_OUT}" | sed '$d' | jq -c '.email, .iss' 2>/dev/null || echo "Failed to parse JSON")"
    else
        echo "[!] ID Token usage failed with HTTP status: ${HTTP_STATUS}"
        echo "[*] Response: $(echo "${CURL_OUT}" | sed '$d')"
    fi
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "[*] Checking logs for ID Token Generation (GenerateIdToken)..."
# GenerateIdToken is a clear indicator of someone creating a session-like token.
run_gcloud logging read "protoPayload.methodName=\"GenerateIdToken\" AND resource.labels.email_id=\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "[*] Checking logs for Service Account activity..."
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.serviceName)"

# --- TEARDOWN ---
if [ "$CREATED_SA" = true ]; then
    echo "[*] TEARDOWN: Cleaning up temporary resources..."
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1550.004 Simulation and Coverage mapping complete."
