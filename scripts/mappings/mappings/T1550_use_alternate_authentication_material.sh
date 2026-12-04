#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1550 - Use Alternate Authentication Material
# Tactics: lateral-movement
# Platform: Google Cloud Platform (GCP)
#
# Description:
# Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, 
# and application access tokens, in order to move laterally within an environment and bypass 
# normal system access controls. In GCP, this often involves using Service Account Keys or 
# Access Tokens to authenticate as a different identity.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1550 (Use Alternate Authentication Material)..."
echo "Tactics: lateral-movement"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"LATERAL_MOVEMENT: USE_ALTERNATE_AUTHENTICATION_MATERIAL\"" \
    --limit=5 2>/dev/null || echo "No SCC findings found or error."
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry (Authentication Material usage)..."
run_gcloud logging read "protoPayload.authenticationInfo.serviceAccountKeyName:* OR protoPayload.methodName=\"GenerateAccessToken\"" --limit 5 --project "${PROJECT_ID}" --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" 2>/dev/null || echo "No relevant telemetry logs found."

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1550 - Use Alternate Authentication Material"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary Service Account..."
SA_NAME="ttp-sim-t1550-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
KEY_FILE="t1550_key.json"

if run_gcloud iam service-accounts create "${SA_NAME}" --display-name="T1550 Simulation SA" --project "${PROJECT_ID}"; then
    CREATED_SA=true
    echo "[+] Created Service Account: ${SA_EMAIL}"
    
    echo "[*] Waiting 10 seconds for Service Account to propagate..."
    sleep 10
    
    # Assign a minimal role to the SA
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None --quiet > /dev/null

    # Grant the current user the ability to impersonate the SA (needed for Token generation)
    CURRENT_USER=$(run_gcloud config get-value account)
    echo "[*] Granting ${CURRENT_USER} 'Service Account Token Creator' on ${SA_EMAIL}..."
    run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
        --member="user:${CURRENT_USER}" \
        --role="roles/iam.serviceAccountTokenCreator" --project "${PROJECT_ID}" --quiet > /dev/null

    echo "[*] Waiting 10 seconds for IAM propagation..."
    sleep 10

    # Attempt to create a Key (often blocked by Org Policy)
    echo "[*] Attempting to create Service Account Key..."
    if run_gcloud iam service-accounts keys create "${KEY_FILE}" --iam-account="${SA_EMAIL}" --project "${PROJECT_ID}" 2>/dev/null; then
        CREATED_KEY=true
        echo "[+] Successfully created Service Account Key."
    else
        echo "[!] Failed to create Service Account Key (Likely blocked by Org Policy)."
        echo "[*] This confirms a strong preventative control for T1550."
    fi
else
    echo "[!] Failed to create Service Account, aborting simulation."
    exit 1
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Using alternate authentication material..."

if [ "$CREATED_KEY" = true ]; then
    echo "[*] Method 1: Using Service Account Key..."
    ORIGINAL_ACCOUNT=$(run_gcloud config get-value account)
    if run_gcloud auth activate-service-account "${SA_EMAIL}" --key-file="${KEY_FILE}" --project="${PROJECT_ID}" --quiet; then
        echo "[+] Authenticated via Key. Listing zones..."
        run_gcloud compute zones list --project="${PROJECT_ID}" --limit=1
        run_gcloud config set account "${ORIGINAL_ACCOUNT}" --quiet
    fi
fi

# Fallback or additional method: Use Access Token
echo "[*] Method 2: Using short-lived Access Token (Application Access Token)..."
MAX_RETRIES=5
RETRY_COUNT=0
TOKEN=""

while [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ]; do
    TOKEN=$(run_gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}" --quiet 2>/dev/null | tr -d '\n\r') || true
    if [ -n "${TOKEN}" ] && [[ ! "${TOKEN}" =~ "ERROR" ]]; then
        break
    fi
    echo "[*] Waiting for impersonation permissions to propagate..."
    RETRY_COUNT=$((RETRY_COUNT+1))
    [ "$RETRY_COUNT" -lt "$MAX_RETRIES" ] && sleep 10
done

if [ -n "${TOKEN}" ]; then
    echo "[+] Generated Access Token for ${SA_EMAIL}."
    echo "[*] Using token via environment variable bypass (CLOUDSDK_AUTH_ACCESS_TOKEN)..."
    export CLOUDSDK_AUTH_ACCESS_TOKEN="${TOKEN}"
    run_gcloud compute zones list --project="${PROJECT_ID}" --limit=1
    unset CLOUDSDK_AUTH_ACCESS_TOKEN
else
    echo "[!] Failed to generate Access Token. Check IAM permissions."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Checking for telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "[*] Checking logs for Token Generation / Key usage..."
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\" OR (protoPayload.methodName=\"GenerateAccessToken\" AND protoPayload.request.name:\"${SA_EMAIL}\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
if [ "$CREATED_KEY" = true ]; then
    rm -f "${KEY_FILE}"
fi

if [ "$CREATED_SA" = true ]; then
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/viewer" --condition=None > /dev/null
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
    echo "[+] Cleaned up SA: ${SA_EMAIL}"
fi

echo ""
echo "[+] T1550 Simulation and Coverage mapping complete."
