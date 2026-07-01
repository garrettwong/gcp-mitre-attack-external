#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"

# MITRE ATT&CK Mapping Script
# Technique: T1098 - Account Manipulation
# Tactics: persistence, privilege-escalation
# Platform: Google Cloud Platform (GCP)

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1098 (Account Manipulation)..."
echo "Tactics: persistence, privilege-escalation"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"SetIamPolicy\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1098 - Account Manipulation (SA Impersonation)"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating target and attacker service accounts..."
TIMESTAMP=$(date +%s)
TARGET_SA_NAME="ttp-target-sa-${TIMESTAMP}"
TARGET_SA_EMAIL="${TARGET_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

ATTACKER_SA_NAME="ttp-attacker-sa-${TIMESTAMP}"
ATTACKER_SA_EMAIL="${ATTACKER_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

run_gcloud iam service-accounts create "${TARGET_SA_NAME}" \
    --display-name="TTP Target SA" \
    --project "${PROJECT_ID}"

run_gcloud iam service-accounts create "${ATTACKER_SA_NAME}" \
    --display-name="TTP Attacker SA" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Granting Service Account User role to attacker..."
# This allows the attacker SA to impersonate the target SA
run_gcloud iam service-accounts add-iam-policy-binding "${TARGET_SA_EMAIL}" \
    --member="serviceAccount:${ATTACKER_SA_EMAIL}" \
    --role="roles/iam.serviceAccountUser" \
    --project "${PROJECT_ID}" \
    --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying IAM policy change..."
# Check if the binding exists
if run_gcloud iam service-accounts get-iam-policy "${TARGET_SA_EMAIL}" \
    --project "${PROJECT_ID}" --format="json" | grep -q "${ATTACKER_SA_EMAIL}"; then
    echo "[+] Success: IAM policy binding verified."
else
    echo "[-] Failure: IAM policy binding not found."
    exit 1
fi

echo "Waiting for logs to propagate (20s)..."
sleep 20
echo "Checking Cloud Audit Logs for SetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName:\"SetIamPolicy\" AND protoPayload.resourceName:\"projects/${PROJECT_ID}/serviceAccounts/${TARGET_SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up..."
run_gcloud iam service-accounts delete "${TARGET_SA_EMAIL}" --project "${PROJECT_ID}" --quiet
run_gcloud iam service-accounts delete "${ATTACKER_SA_EMAIL}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1098 Simulation and Coverage mapping complete."
