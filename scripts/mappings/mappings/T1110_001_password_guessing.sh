#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1110.001 - Password Guessing
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts.
# In GCP, this often manifests as brute-forcing API keys, or guessing passwords for identities (though less common for IAM, more common for applications on GCE).
#
# This script simulates a password guessing attempt against a mock endpoint or service account
# to demonstrate coverage and telemetry.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1110.001 (Password Guessing)..."
echo "Tactics: credential-access"
echo "====================================================================="

# --- 1. Setup ---
echo "[*] Setting up simulation environment..."
# In a real scenario, we might create a dummy service account or user.
# For simulation, we'll ensure we have the necessary identifiers.
TEST_SA="password-guessing-test@${PROJECT_ID}.iam.gserviceaccount.com"

# --- 2. Execution (Simulation) ---
echo "[*] Executing Password Guessing simulation..."
# We simulate multiple failed attempts to authenticate or access a resource.
# This would trigger telemetry in Cloud Audit Logs.

for i in {1..5}; do
    echo "[!] Attempt $i: Trying to authenticate as ${TEST_SA} with guessed password..."
    # Simulating a failed authentication attempt
    # In reality, run_gcloud auth login or similar would be used.
    # Here we use run_gcloud to generate mock telemetry if SIMULATE_GCP is true.
    run_gcloud auth activate-service-account "${TEST_SA}" --key-file=/tmp/non_existent_key.json 2>/dev/null || true
done

# --- 3. Prevention / Organization Policies ---
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# --- 4. Detection / Security Command Center (SCC) ---
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"CREDENTIAL_ACCESS: PASSWORD_GUESSING\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# --- 5. Telemetry / Cloud Audit Logs (Validation) ---
echo "[*] Simulating Cloud Logging query for telemetry..."
# Query for failed login attempts or IAM policy checks
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fpolicy\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

# --- 6. Teardown ---
echo "[*] Cleaning up simulation environment..."
# Delete any temporary files or resources created
rm -f /tmp/non_existent_key.json

echo "[+] Coverage mapping and simulation complete for T1110.001."
