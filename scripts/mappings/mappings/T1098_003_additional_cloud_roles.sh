#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1098.003 - Additional Cloud Roles
# Tactics: persistence, privilege-escalation
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may add additional roles or permissions to an adversary-controlled cloud account to maintain persistent access to a tenant. For example, adversaries may update IAM policies in cloud-based
# environments to add additional roles to an account.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1098.003 (Additional Cloud Roles)..."
echo "Tactics: persistence, privilege-escalation"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"SetIamPolicy\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1098.003 - Additional Cloud Roles"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary service account for simulation..."
SA_NAME="ttp-sim-t1098-003-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1098.003" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Adding additional cloud roles to the service account..."
# Adversary adds a powerful role to maintain persistence
# This action generates a SetIamPolicy event in Cloud Audit Logs
echo "Adding 'roles/storage.admin' to ${SA_EMAIL}..."
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/storage.admin" \
    --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry in Cloud Audit Logs..."
echo "Waiting for logs to propagate (20s)..."
sleep 20
echo "Checking logs for SetIamPolicy events involving the test service account..."
run_gcloud logging read "protoPayload.methodName:\"SetIamPolicy\" AND protoPayload.serviceData.policyDelta.bindingDeltas.member:\"serviceAccount:${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
# Remove the IAM binding
echo "Removing IAM policy binding..."
run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/storage.admin" \
    --quiet

# Delete the service account
echo "Deleting service account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1098.003 Simulation and Coverage mapping complete."
