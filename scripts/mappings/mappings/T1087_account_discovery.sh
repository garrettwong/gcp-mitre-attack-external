#!/usr/bin/env bash

source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1087 - Account Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to get a listing of valid accounts, usernames, or email addresses on a system or within a compromised environment. This information can help adversaries determine which accounts exist to aid in follow-on behavior.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1087 (Account Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: IAM DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.iam.v1.IAMPolicy.GetIamPolicy\" OR protoPayload.methodName=\"google.iam.admin.v1.ListServiceAccounts\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1087 - Account Discovery"
echo "====================================================================="

# --- SETUP ---
SA_NAME="ttp-sim-t1087-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "[*] SETUP: Creating a temporary service account for simulation: ${SA_EMAIL}"

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1087" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Account Discovery..."

echo "Listing all service accounts in the project..."
run_gcloud iam service-accounts list --project "${PROJECT_ID}" --format="table(email, displayName)"

echo "Listing project-level IAM policy (reveals users, groups, and service accounts)..."
# Use mktemp so concurrent runs cannot clobber each other's policy dump.
POLICY_FILE=$(mktemp /tmp/t1087_iam_policy.XXXXXXXX.json)
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" > "${POLICY_FILE}"

echo "Listing IAM roles to identify potential privilege escalation paths..."
run_gcloud iam roles list --project "${PROJECT_ID}" --limit 10 --format="table(name, title)"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Account Discovery events..."
run_gcloud logging read "protoPayload.methodName=(\"google.iam.v1.IAMPolicy.GetIamPolicy\" OR \"google.iam.admin.v1.ListServiceAccounts\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary service account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
rm -f "${POLICY_FILE}"

echo ""
echo "[+] T1087 Simulation and Coverage mapping complete."
