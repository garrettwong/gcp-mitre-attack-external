#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1555 - Credentials from Password Stores
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may search for common password storage locations to obtain user credentials.
# In GCP, this can include searching for credentials in Cloud Storage, Secret Manager,
# or OS Login profiles which store SSH keys.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1555 (Credentials from Password Stores)..."
echo "Tactics: credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND (category=\"CREDENTIAL_ACCESS: SECRET_MANAGER\" OR category=\"CREDENTIAL_EXPOSURE\")" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "protoPayload.methodName:\"google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion\" OR protoPayload.methodName:\"oslogin.loginProfile.get\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1555 - Credentials from Password Stores"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Ensuring necessary APIs are enabled..."
run_gcloud services enable secretmanager.googleapis.com oslogin.googleapis.com --project "${PROJECT_ID}" --quiet

SECRET_NAME="ttp-sim-t1555-$(date +%s)"
SECRET_VALUE="MYSUPERSECRETVALUE"

echo "[*] SETUP: Creating a temporary secret in Secret Manager..."
if run_gcloud secrets create "${SECRET_NAME}" --replication-policy="user-managed" --locations="us-east1" --project "${PROJECT_ID}" --quiet; then
    echo -n "${SECRET_VALUE}" | run_gcloud secrets versions add "${SECRET_NAME}" --data-file=- --project "${PROJECT_ID}" --quiet
    CREATED_SECRET=true
else
    echo "[!] Failed to create secret."
    CREATED_SECRET=false
fi

# Cleanup trap
cleanup() {
    echo ""
    echo "[*] TEARDOWN: Cleaning up temporary resources..."
    if [ "$CREATED_SECRET" = true ]; then
        run_gcloud secrets delete "${SECRET_NAME}" --project "${PROJECT_ID}" --quiet
    fi
}
trap cleanup EXIT

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating discovery and access of credentials..."

# 1. Access Secret Manager (Generic Password Store)
if [ "$CREATED_SECRET" = true ]; then
    echo "[*] Accessing Secret Manager to retrieve credentials..."
    run_gcloud secrets versions access 1 --secret="${SECRET_NAME}" --project "${PROJECT_ID}"
fi

# 2. Access OS Login profile (GCP-specific SSH Key store)
CURRENT_USER=$(run_gcloud config get-value account)
echo "[*] Attempting to describe OS Login profile for current user: ${CURRENT_USER}..."
run_gcloud compute os-login describe-profile --project "${PROJECT_ID}" 2>/dev/null || echo "[!] OS Login profile not found or access denied."

# 3. List buckets (where credentials might be stored)
echo "[*] Listing GCS buckets as potential credential storage locations..."
run_gcloud storage ls --project "${PROJECT_ID}" | head -n 5

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

LOG_QUERY="protoPayload.serviceName=\"secretmanager.googleapis.com\" OR protoPayload.methodName:\"oslogin\""
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo ""
echo "[+] T1555 Simulation and Coverage mapping complete."
