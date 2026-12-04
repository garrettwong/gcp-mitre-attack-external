#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1548 - Abuse Elevation Control Mechanism
# Tactics: privilege-escalation
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. 
# In GCP, this can involve misusing Service Account Impersonation or OS Login features to gain elevated access.

PROJECT_ID="${PROJECT_SECURE:-}"
if [ -z "${PROJECT_ID}" ]; then
    # Tolerated: an empty result falls through to the clear error below.
    PROJECT_ID=$(run_gcloud config get-value project) || true
fi
CURRENT_ACCOUNT=$(run_gcloud config get-value account) || true

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

ACCOUNT_TYPE="user"
if [[ $CURRENT_ACCOUNT == *"gserviceaccount.com"* ]]; then
  ACCOUNT_TYPE="serviceAccount"
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1548 (Abuse Elevation Control Mechanism)..."
echo "Tactics: privilege-escalation"
echo "Project ID: ${PROJECT_ID}"
echo "Current Account: ${ACCOUNT_TYPE}:${CURRENT_ACCOUNT}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountImpersonation --project "${PROJECT_ID}" || echo "Policy constraints/iam.disableServiceAccountImpersonation not found."
run_gcloud org-policies describe constraints/compute.requireOsLogin --project "${PROJECT_ID}" || echo "Policy constraints/compute.requireOsLogin not found."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PRIVILEGE_ESCALATION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"GenerateAccessToken\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1548 - Abusing Service Account Impersonation for Privilege Escalation"
echo "====================================================================="

# --- SETUP ---
# Create a privileged SA that we will "abuse" to gain access
TARGET_SA_NAME="ttp-priv-sa-$(date +%s)"
TARGET_SA_EMAIL="${TARGET_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "[*] SETUP: Creating privileged service account: ${TARGET_SA_EMAIL}"
run_gcloud iam service-accounts create "${TARGET_SA_NAME}" \
    --display-name="T1548 Privileged SA" \
    --project "${PROJECT_ID}"

echo "[*] SETUP: Waiting 10 seconds for SA creation to propagate..."
sleep 10

echo "[*] SETUP: Granting 'roles/storage.admin' to the Privileged SA (the 'elevation' we want)..."
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${TARGET_SA_EMAIL}" \
    --role="roles/storage.admin" --quiet

echo "[*] SETUP: Granting current account (${CURRENT_ACCOUNT}) permission to impersonate this SA..."
run_gcloud iam service-accounts add-iam-policy-binding "${TARGET_SA_EMAIL}" \
    --member="${ACCOUNT_TYPE}:${CURRENT_ACCOUNT}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --project "${PROJECT_ID}" --quiet

echo "[*] SETUP: Waiting 60 seconds for IAM policy propagation..."
sleep 60

# --- EXECUTION ---
echo "[*] EXECUTION: Abusing elevation control by performing an action as the privileged SA..."
BUCKET_NAME="ttp-sim-t1548-$(date +%s)"
echo "Attempting to create a bucket using impersonation of ${TARGET_SA_EMAIL}..."

# We use --impersonate-service-account to execute a command with the SA's privileges
# This effectively bypasses the current account's own permissions by elevating to the SA's permissions
if run_gcloud storage buckets create "gs://${BUCKET_NAME}" \
    --project "${PROJECT_ID}" \
    --location="us-east1" \
    --impersonate-service-account="${TARGET_SA_EMAIL}" --quiet; then
    echo "[+] SUCCESS: Successfully abused elevation control to create a resource."
else
    echo "[-] FAILURE: Failed to perform elevated action. Check IAM permissions and propagation."
    # We'll try one more time if it's a propagation issue
    echo "[*] Retrying in 30 seconds..."
    sleep 30
    run_gcloud storage buckets create "gs://${BUCKET_NAME}" \
        --project "${PROJECT_ID}" \
        --location="us-east1" \
        --impersonate-service-account="${TARGET_SA_EMAIL}" --quiet
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the action and telemetry..."
# Check if bucket exists
if run_gcloud storage buckets describe "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" > /dev/null 2>&1; then
    echo "[+] Validation: Bucket gs://${BUCKET_NAME} exists."
else
    echo "[-] Validation: Bucket gs://${BUCKET_NAME} was not found."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${TARGET_SA_EMAIL}\" AND protoPayload.methodName:\"storage.buckets.create\"" \
    --project "${PROJECT_ID}" --limit 5

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" || true
run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${TARGET_SA_EMAIL}" \
    --role="roles/storage.admin"
run_gcloud iam service-accounts delete "${TARGET_SA_EMAIL}" --project "${PROJECT_ID}"

echo ""
echo "[+] T1548 Simulation and Coverage mapping complete."
