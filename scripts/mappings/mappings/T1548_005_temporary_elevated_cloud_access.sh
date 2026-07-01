#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1548.005 - Temporary Elevated Cloud Access
# Tactics: privilege-escalation
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may abuse permission configurations that allow them to gain temporarily elevated access to cloud resources. 
# In GCP, this can be achieved through Service Account Impersonation (generating short-lived tokens) or 
# by abusing Just-In-Time (JIT) access configurations like IAM Privileged Access Manager (PAM).

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
CURRENT_ACCOUNT=$(run_gcloud config get-value account)

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

# Determine if the current account is a user or a service account
ACCOUNT_TYPE="user"
if [[ $CURRENT_ACCOUNT == *"gserviceaccount.com"* ]]; then
  ACCOUNT_TYPE="serviceAccount"
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1548.005 (Temporary Elevated Cloud Access)..."
echo "Tactics: privilege-escalation"
echo "Project ID: ${PROJECT_ID}"
echo "Current Account: ${ACCOUNT_TYPE}:${CURRENT_ACCOUNT}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountImpersonation --project "${PROJECT_ID}" || echo "Policy constraints/iam.disableServiceAccountImpersonation not found or not enforced."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PRIVILEGE_ESCALATION: IAM_IMPERSONATION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"GenerateAccessToken\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1548.005 - Service Account Impersonation"
echo "====================================================================="

# --- SETUP ---
TARGET_SA_NAME="ttp-target-sa-$(date +%s)"
TARGET_SA_EMAIL="${TARGET_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "[*] SETUP: Creating target service account: ${TARGET_SA_EMAIL}"
run_gcloud iam service-accounts create "${TARGET_SA_NAME}" \
    --display-name="T1548.005 Target SA" \
    --project "${PROJECT_ID}"

echo "[*] SETUP: Granting current account (${CURRENT_ACCOUNT}) the 'iam.serviceAccountTokenCreator' role on Target SA..."
run_gcloud iam service-accounts add-iam-policy-binding "${TARGET_SA_EMAIL}" \
    --member="${ACCOUNT_TYPE}:${CURRENT_ACCOUNT}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --project "${PROJECT_ID}" --quiet

echo "[*] SETUP: Waiting 60 seconds for IAM policy propagation..."
sleep 60

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating temporary elevated access via token generation (impersonation)..."
echo "Requesting short-lived access token for ${TARGET_SA_EMAIL}..."
# Using --impersonate-service-account flag with run_gcloud
run_gcloud auth print-access-token --impersonate-service-account="${TARGET_SA_EMAIL}" --quiet > /dev/null

if [ $? -eq 0 ]; then
    echo "[+] Successfully generated temporary access token via impersonation."
else
    echo "[-] Failed to generate access token. Note: IAM propagation can sometimes take longer than 60s."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry in Cloud Audit Logs..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20

# Search for the GenerateAccessToken event in the audit logs
run_gcloud logging read "protoPayload.methodName:\"GenerateAccessToken\" AND resource.labels.email=\"${TARGET_SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up simulation resources..."
# Remove the IAM binding
run_gcloud iam service-accounts remove-iam-policy-binding "${TARGET_SA_EMAIL}" \
    --member="${ACCOUNT_TYPE}:${CURRENT_ACCOUNT}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --project "${PROJECT_ID}" --quiet

# Delete the SA
run_gcloud iam service-accounts delete "${TARGET_SA_EMAIL}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1548.005 Simulation and Coverage mapping complete."
