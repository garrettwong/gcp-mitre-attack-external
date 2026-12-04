#!/usr/bin/env bash

source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1110.004 - Credential Stuffing
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may use credentials obtained from breach dumps of unrelated accounts to gain access to target accounts through credential overlap. 
# This simulation iterates through multiple potential service accounts to simulate "stuffing" known or guessed credentials.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1110.004 (Credential Stuffing)..."
echo "Tactics: credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"CREDENTIAL_ACCESS: CREDENTIAL_STUFFING\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1110.004 - Credential Stuffing"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating temporary service accounts for simulation..."
SA_PREFIX="ttp-sim-t1110-004-$(date +%s)"
SA_NAMES=("${SA_PREFIX}-1" "${SA_PREFIX}-2")
SA_EMAILS=()

for NAME in "${SA_NAMES[@]}"; do
    EMAIL="${NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
    SA_EMAILS+=("${EMAIL}")
    echo "Creating SA: ${EMAIL}"
    run_gcloud iam service-accounts create "${NAME}" \
        --display-name="TTP Simulation T1110.004" \
        --project "${PROJECT_ID}"
done

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Credential Stuffing simulation..."
# We simulate stuffing by attempting to use multiple identities with invalid credentials.
# In a real attack, these would be valid credentials from another breach.

# List of accounts to "stuff" - combination of existing and non-existing
STUFF_LIST=("${SA_EMAILS[0]}" "fake-user-1@${PROJECT_ID}.iam.gserviceaccount.com" "${SA_EMAILS[1]}" "admin-backup@${PROJECT_ID}.iam.gserviceaccount.com")

# Use mktemp so concurrent runs cannot clobber each other's dummy key.
DUMMY_KEY=$(mktemp /tmp/dummy_key.XXXXXXXX.json)
for TARGET_SA in "${STUFF_LIST[@]}"; do
    echo "[!] Attempting credential stuffing against ${TARGET_SA}..."
    # Attempting to activate SA with a dummy key file
    # This generates failed authentication telemetry if the SA exists, or "not found" errors if it doesn't.
    echo '{"type": "service_account", "project_id": "'"${PROJECT_ID}"'", "private_key": "invalid"}' > "${DUMMY_KEY}"
    run_gcloud auth activate-service-account "${TARGET_SA}" --key-file="${DUMMY_KEY}" 2>/dev/null || echo "    Result: Authentication failed (as expected)"
done

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for failed authentication or service account access attempts..."
# Note: Failed authentication for SAs often shows up in audit logs if 'Data Access' logs are enabled for IAM.
# However, even without them, we can check for the attempts if we had used a different method.
# Here we just show how to query for relevant logs.
run_gcloud logging read "resource.type=\"service_account\" AND protoPayload.status.code!=\"0\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.status.message)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary service accounts..."
for EMAIL in "${SA_EMAILS[@]}"; do
    echo "Deleting SA: ${EMAIL}"
    run_gcloud iam service-accounts delete "${EMAIL}" --project "${PROJECT_ID}"
done
rm -f "${DUMMY_KEY}"

echo ""
echo "[+] T1110.004 Simulation and Coverage mapping complete."
