#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1069.003 - Cloud Groups
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to find cloud groups and permission settings. The knowledge of cloud permission groups can help adversaries determine the particular roles of users and groups within an environment.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1069.003 (Cloud Groups)..."
echo "Tactics: discovery"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: iam.disableServiceAccountKeyCreation is a common IAM policy check
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
# Note: SCC findings require ORG_ID
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.v1.IAMPolicy.GetIamPolicy\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1069.003 - Cloud Groups Discovery"
echo "====================================================================="

# --- SETUP ---
SA_NAME="ttp-sim-t1069-003-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "[*] SETUP: Creating a temporary service account for simulation: ${SA_EMAIL}"

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1069.003" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Cloud Groups/Permissions discovery..."
# Discovery of IAM policies (which contains groups and members)
echo "Listing IAM policy for project ${PROJECT_ID}..."
# Use mktemp so concurrent runs cannot clobber each other's policy dump.
POLICY_FILE=$(mktemp /tmp/iam_policy.XXXXXXXX.json)
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" > "${POLICY_FILE}"

# Discovery of IAM roles
echo "Listing IAM roles available in project..."
run_gcloud iam roles list --project "${PROJECT_ID}" --limit 10 --format="table(name, title)"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
# Check if the get-iam-policy call was logged
echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for recent GetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName=\"google.iam.v1.IAMPolicy.GetIamPolicy\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary service account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
rm -f "${POLICY_FILE}"

echo ""
echo "[+] T1069.003 Simulation and Coverage mapping complete."
