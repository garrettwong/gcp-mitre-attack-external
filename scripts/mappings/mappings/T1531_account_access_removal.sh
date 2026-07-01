#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1531 - Account Access Removal
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may interrupt availability of system and network resources by inhibiting access to accounts utilized by legitimate users. 
# Accounts may be deleted, locked, or manipulated (ex: changed credentials) to remove access.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1531 (Account Access Removal)..."
echo "Tactics: impact"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: There isn't a direct org policy to prevent SA deletion, but we can check related ones.
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"IMPACT: ACCOUNT_DELETION\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.admin.v1.DeleteServiceAccount\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1531 - Account Access Removal (SA Deletion)"
echo "====================================================================="

# --- SETUP ---
SA_NAME="ttp-sim-t1531-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "[*] SETUP: Creating a temporary service account to be removed: ${SA_EMAIL}"
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1531" \
    --project "${PROJECT_ID}"

# Wait for SA to be created
sleep 5

# --- EXECUTION ---
echo "[*] EXECUTION: Removing account access by deleting the Service Account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the account was removed and checking telemetry..."
MAX_RETRIES=5
RETRY_COUNT=0
SUCCESS=false

while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    echo "[*] Validation attempt $((RETRY_COUNT+1))/$MAX_RETRIES..."
    if ! run_gcloud iam service-accounts list --project "${PROJECT_ID}" --filter="email:${SA_EMAIL}" --format="value(email)" | grep -q "${SA_EMAIL}"; then
        echo "[+] SUCCESS: Service account ${SA_EMAIL} was successfully removed."
        SUCCESS=true
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    sleep 10
done

if [ "$SUCCESS" = false ]; then
    echo "[-] FAILURE: Service account ${SA_EMAIL} still exists after deletion attempt."
fi

echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for DeleteServiceAccount events..."
run_gcloud logging read "protoPayload.methodName=\"google.iam.admin.v1.DeleteServiceAccount\" AND protoPayload.request.name:\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
# If deletion failed in execution, attempt again as teardown
if run_gcloud iam service-accounts list --project "${PROJECT_ID}" --filter="email:${SA_EMAIL}" --format="value(email)" | grep -q "${SA_EMAIL}"; then
    echo "[*] TEARDOWN: Cleanup - deleting service account again..."
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet
else
    echo "[*] TEARDOWN: No cleanup needed (SA already removed)."
fi

echo ""
echo "[+] T1531 Simulation and Coverage mapping complete."
