#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Mapping Script
# Technique: T1087.004 - Cloud Account (Discovery)
# Tactics: discovery

# Description:
# Adversaries may attempt to get a listing of cloud accounts. Cloud accounts are those 
# created and configured by an organization for use by users, service accounts, or 
# for administration of resources.


# Determine Project ID
PROJECT_ID=$(run_gcloud config get-value project 2>/dev/null) || true
if [ -z "${PROJECT_ID}" ]; then
    PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
fi

echo "====================================================================="
echo "Active Simulation for T1087.004 (Cloud Account Discovery)"
echo "Project: ${PROJECT_ID}"
echo "====================================================================="

# --- SETUP ---
SA_NAME="ttp-sim-t1087-004-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "[*] SETUP: Creating a temporary service account for simulation: ${SA_EMAIL}"

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1087.004" \
    --project "${PROJECT_ID}"

echo "[*] Waiting for propagation (5s)..."
sim_sleep 5

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Cloud Account discovery..."

# 1. Listing all service accounts in the project
echo "[>] Listing service accounts in project: ${PROJECT_ID}"
run_gcloud iam service-accounts list --project "${PROJECT_ID}" --limit=10

# 2. Listing project-level IAM policy (to see users/groups/service accounts and their roles)
echo "[>] Listing project-level IAM policy for: ${PROJECT_ID}"
# Use mktemp so concurrent runs cannot clobber each other's policy dump.
POLICY_FILE=$(mktemp /tmp/t1087_004_iam_policy.XXXXXXXX.json)
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" > "${POLICY_FILE}"
# Displaying a snippet of the members
grep "member" "${POLICY_FILE}" | head -n 10

# 3. Listing details for the specifically created service account
echo "[>] Describing specific service account: ${SA_EMAIL}"
run_gcloud iam service-accounts describe "${SA_EMAIL}" --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry in Cloud Audit Logs..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
echo "[*] Waiting 30 seconds for logs to propagate..."
sim_sleep 30

# Search for the list and get-iam-policy events
run_gcloud logging read "protoPayload.methodName:(\"google.iam.v1.IAMPolicy.GetIamPolicy\" OR \"google.iam.v1.ServiceAccounts.ListServiceAccounts\")" \
    --project "${PROJECT_ID}" --limit=5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" || echo "No logs found yet. Propagation might take longer."

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary service account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
rm -f "${POLICY_FILE}"

echo "====================================================================="
echo "[+] Simulation complete for T1087.004."
echo "====================================================================="
