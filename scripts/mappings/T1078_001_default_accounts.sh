#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1078.001 - Default Accounts
# Tactics: stealth, persistence, privilege-escalation, initial-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may obtain and abuse credentials of a default account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. 
# In GCP, this often refers to the Compute Engine default service account or the App Engine default service account which are created automatically and may have broad (Editor) permissions.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1078.001 (Default Accounts)..."
echo "Tactics: stealth, persistence, privilege-escalation, initial-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Policy that restricts service account key creation
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"GetIamPolicy\"" --limit=3 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1078.001 - Default Accounts Abuse"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Identifying default compute service account..."
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
DEFAULT_COMPUTE_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
echo "Target Default Account: ${DEFAULT_COMPUTE_SA}"

# Create a temporary bucket for discovery simulation
TEMP_BUCKET="ttp-sim-default-acc-$(date +%s)"
echo "[*] SETUP: Creating temporary bucket ${TEMP_BUCKET}..."
run_gsutil mb -p "${PROJECT_ID}" "gs://${TEMP_BUCKET}"

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating abuse of default account for discovery..."

# 1. Discovery: Checking permissions of the default account
echo "[1] Checking IAM bindings for the default service account..."
run_gcloud projects get-iam-policy "${PROJECT_ID}" \
    --filter="bindings.members:${DEFAULT_COMPUTE_SA}" \
    --format="table(bindings.role)"

# 2. Discovery: Listing resources using active identity (simulating an adversary who has gained default account access)
echo "[2] Listing buckets (Discovery phase)..."
run_gsutil ls -p "${PROJECT_ID}"

# 3. Persistence/Access: Checking if the default account has keys (Adversaries may check for existing keys or create new ones)
echo "[3] Checking for service account keys..."
run_gcloud iam service-accounts keys list --iam-account="${DEFAULT_COMPUTE_SA}" --project="${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 10 seconds for logs..."
sleep 10

echo "Checking logs for GetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName:\"GetIamPolicy\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName)"

echo "Checking logs for ServiceAccountKey list events..."
run_gcloud logging read "protoPayload.methodName:\"google.iam.admin.v1.ListServiceAccountKeys\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary bucket..."
run_gsutil rm -r "gs://${TEMP_BUCKET}"

echo ""
echo "[+] T1078.001 Simulation and Coverage mapping complete."
