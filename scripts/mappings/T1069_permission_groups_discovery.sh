#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1069 - Permission Groups Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to discover group and permission settings. This information can help adversaries determine which user accounts and groups are available, the membership of users in particular groups, and the permissions assigned to those groups.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1069 (Permission Groups Discovery)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Common policy that restricts IAM changes/visibility
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: IAM POLICY SEARCH\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Search for IAM policy retrieval which is a primary telemetry source for T1069
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.v1.IAMPolicy.GetIamPolicy\"" --limit=3 --project "${PROJECT_ID}" --format="table(timestamp, protoPayload.methodName)"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1069 - Permission Groups Discovery"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary custom role to discover..."
ROLE_ID="ttp_sim_role_$(date +%s)"
run_gcloud iam roles create "${ROLE_ID}" \
    --project "${PROJECT_ID}" \
    --title "TTP Simulation Role T1069" \
    --permissions "iam.roles.get,iam.roles.list" \
    --stage "GA"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Permission Groups discovery..."

echo "[1] Listing project-level IAM policy (Discovery of groups and members)..."
# Use mktemp so concurrent runs cannot clobber each other's policy dump.
POLICY_FILE=$(mktemp /tmp/t1069_iam_policy.XXXXXXXX.json)
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" > "${POLICY_FILE}"

echo "[2] Listing custom IAM roles in the project..."
# Fixed: --show-deleted doesn't take a value in some run_gcloud versions, or requires --no-show-deleted
run_gcloud iam roles list --project "${PROJECT_ID}" --limit 10 --format="table(name, title)"

echo "[3] Describing the created custom role..."
run_gcloud iam roles describe "${ROLE_ID}" --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 15 seconds for logs to propagate..."
sleep 15

echo "Checking logs for recent GetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName=\"google.iam.v1.IAMPolicy.GetIamPolicy\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "Checking logs for recent ListRoles events..."
run_gcloud logging read "protoPayload.methodName:\"ListRoles\" AND resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary custom role..."
run_gcloud iam roles delete "${ROLE_ID}" --project "${PROJECT_ID}"
rm -f "${POLICY_FILE}"

echo ""
echo "[+] T1069 Simulation and Coverage mapping complete."
