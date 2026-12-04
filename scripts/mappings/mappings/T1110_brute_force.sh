#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1110 - Brute Force
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may use brute force techniques to gain access to accounts when passwords are unknown 
# or when password hashes are obtained. This involves systematically attempting many passwords 
# or keys against an account until one works.
#
# This script simulates a brute force attempt against a service account
# to demonstrate coverage, telemetry, and detection capabilities.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1110 (Brute Force)..."
echo "Tactics: credential-access"
echo "====================================================================="

# --- 1. Setup ---
echo "[*] Setting up simulation environment..."
TEST_SA="brute-force-target@${PROJECT_ID}.iam.gserviceaccount.com"
DUMMY_KEY=$(mktemp /tmp/brute_force_dummy_key.XXXXXXXX.json)
echo '{"type": "service_account", "project_id": "'"${PROJECT_ID}"'", "private_key": "invalid_key_content"}' > "${DUMMY_KEY}"

# --- 2. Execution (Simulation) ---
echo "[*] Executing Brute Force simulation..."
# We simulate multiple failed attempts to authenticate against a single principal.
# Brute force typically involves a higher volume of attempts than simple guessing.

for i in {1..10}; do
    echo "[!] Brute Force Attempt $i: Trying to authenticate as ${TEST_SA}..."
    # In reality, this would generate multiple failed auth logs.
    # We use run_gcloud (which handles simulation) to trigger telemetry.
    run_gcloud auth activate-service-account "${TEST_SA}" --key-file="${DUMMY_KEY}" 2>/dev/null || true
done

# --- 3. Prevention / Organization Policies ---
echo "[*] Checking associated Organization Policies..."
# Prevention: Disabling service account key creation limits the attack surface for key-based brute force.
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# --- 4. Detection / Security Command Center (SCC) ---
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  # Category might be CREDENTIAL_ACCESS: BRUTE_FORCE or similar depending on SCC source
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category:\"BRUTE_FORCE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# --- 5. Telemetry / Cloud Audit Logs (Validation) ---
echo "[*] Simulating Cloud Logging query for telemetry..."
# Query for failed authentication attempts or related IAM activity
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fpolicy\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

# --- 6. Teardown ---
echo "[*] Cleaning up simulation environment..."
rm -f "${DUMMY_KEY}"

echo "[+] Coverage mapping and simulation complete for T1110."
