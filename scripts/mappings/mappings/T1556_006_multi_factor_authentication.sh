#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1556.006 - Multi-Factor Authentication
# Tactics: defense-impairment, persistence, credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may disable or modify multi-factor authentication (MFA) mechanisms to enable persistent access to compromised accounts.
#
# This script maps Google Cloud controls, telemetry, and policies 
# to demonstrate coverage for this specific TTP.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

# Function fallback if common.sh is not available or run_gcloud not defined

echo "====================================================================="
echo "Evaluating GCP Coverage for T1556.006 (Multi-Factor Authentication)..."
echo "Tactics: defense-impairment, persistence, credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: constraints/iam.disableServiceAccountKeyCreation is used as a proxy for IAM-related hardening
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
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"SetIamPolicy\" OR protoPayload.methodName:\"UpdateUser\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1556.006 - MFA Modification (Policy Simulation)"
echo "====================================================================="
# Simulation Note: Disabling MFA on a real user often requires Cloud Identity / Google Workspace admin 
# privileges and is hard to script without browser automation. 
# We will simulate this by modifying an IAM policy or adding a 'backdoor' credential 
# that bypasses MFA requirements (e.g., a Service Account Key).

# --- SETUP ---
echo "[*] SETUP: Creating a temporary service account..."
TIMESTAMP=$(date +%s)
SA_NAME="ttp-mfa-bypass-sa-${TIMESTAMP}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP MFA Bypass SA" \
    --project "${PROJECT_ID}" || { echo "Failed to create service account. Exiting."; exit 1; }

echo "Waiting for service account to propagate..."
sleep 10

# --- EXECUTION ---
echo "[*] EXECUTION: Adding a 'backdoor' IAM policy binding (Simulating MFA bypass for a principal)..."
# In some scenarios, adversaries might grant a role to a user or service account they control
# that allows them to bypass MFA-protected paths or gain persistent access.
# Here we simulate adding a binding to the service account itself or the project.
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" \
    --project "${PROJECT_ID}" --quiet || { echo "Failed to add IAM binding. Exiting."; exit 1; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying IAM binding and telemetry..."
if run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" | grep -q "${SA_EMAIL}"; then
    echo "[+] SUCCESS: Backdoor IAM binding verified."
else
    echo "[-] FAILURE: IAM binding not found."
    exit 1
fi

echo "Waiting for logs to propagate (20s)..."
sleep 20
echo "Checking Cloud Audit Logs for SetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName:\"SetIamPolicy\" AND protoPayload.resourceName:\"projects/${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up..."
run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" \
    --project "${PROJECT_ID}" --quiet
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1556.006 Simulation and Coverage mapping complete."
