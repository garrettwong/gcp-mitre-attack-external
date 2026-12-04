#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1110.003 - Password Spraying
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may use a single or small list of commonly used passwords against many different accounts 
# to attempt to acquire valid account credentials. Password spraying uses one password against many 
# accounts to avoid account lockouts that can occur when many passwords are attempted against a single account.
#
# This script simulates a password spraying attempt against multiple service accounts
# to demonstrate coverage, telemetry, and detection capabilities.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1110.003 (Password Spraying)..."
echo "Tactics: credential-access"
echo "====================================================================="

# --- 1. Setup ---
echo "[*] Setting up simulation environment..."
# Define a list of target service accounts for the spray
TEST_SAS=(
    "admin-test@${PROJECT_ID}.iam.gserviceaccount.com"
    "dev-test@${PROJECT_ID}.iam.gserviceaccount.com"
    "backup-test@${PROJECT_ID}.iam.gserviceaccount.com"
    "operator-test@${PROJECT_ID}.iam.gserviceaccount.com"
    "viewer-test@${PROJECT_ID}.iam.gserviceaccount.com"
)

# --- 2. Execution (Simulation) ---
echo "[*] Executing Password Spraying simulation..."
# We simulate trying a "common password" (represented here by a dummy key) 
# against multiple service accounts.
COMMON_DUMMY_KEY=$(mktemp /tmp/common_dummy_key.XXXXXXXX.json)
echo '{"type": "service_account", "project_id": "'"${PROJECT_ID}"'", "private_key": "invalid"}' > "${COMMON_DUMMY_KEY}"

for SA in "${TEST_SAS[@]}"; do
    echo "[!] Spraying: Attempting to authenticate as ${SA} with common dummy key..."
    # In reality, this would generate "Identity attempt" or "Login" logs.
    # We use run_gcloud to simulate the telemetry.
    run_gcloud auth activate-service-account "${SA}" --key-file="${COMMON_DUMMY_KEY}" 2>/dev/null || true
done

# --- 3. Prevention / Organization Policies ---
echo "[*] Checking associated Organization Policies..."
# Org policies that help mitigate impacts or restrict account creation
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# --- 4. Detection / Security Command Center (SCC) ---
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"CREDENTIAL_ACCESS: PASSWORD_SPRAYING\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# --- 5. Telemetry / Cloud Audit Logs (Validation) ---
echo "[*] Simulating Cloud Logging query for telemetry..."
# Query for failed authentication attempts across multiple identities
# In a real spray, we'd see multiple failed auths from the same IP across different principals.
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fpolicy\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

# --- 6. Teardown ---
echo "[*] Cleaning up simulation environment..."
rm -f "${COMMON_DUMMY_KEY}"

echo "[+] Coverage mapping and simulation complete for T1110.003."
