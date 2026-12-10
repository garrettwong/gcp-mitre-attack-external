#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Mapping Script
# Technique: T1078.004 - Cloud Accounts
# Tactics: stealth, persistence, privilege-escalation, initial-access

# Description:
# Valid accounts in cloud environments may allow adversaries to perform actions to achieve 
# Initial Access, Persistence, Privilege Escalation, or Defense Evasion.


PROJECT_ID=$(run_gcloud config get-value project)
SA_NAME="mitre-valid-account-test"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
ORIGINAL_ACCOUNT=$(run_gcloud auth list --filter="status:ACTIVE" --format="value(account)" | head -n 1)

echo "====================================================================="
echo "Active Simulation for T1078.004 (Cloud Accounts)"
echo "Project: ${PROJECT_ID}"
echo "User: ${ORIGINAL_ACCOUNT}"
echo "====================================================================="

# --- SETUP ---
echo "[*] Phase 1: Setup..."
echo "[+] Creating service account: ${SA_NAME}"
run_gcloud iam service-accounts create "${SA_NAME}" --display-name="MITRE Test Account" --project="${PROJECT_ID}"

echo "[+] Waiting for SA propagation (10s)..."
sim_sleep 10

echo "[+] Assigning roles/viewer to the service account at project level"
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" --quiet > /dev/null

echo "[+] Granting ${ORIGINAL_ACCOUNT} impersonation rights on the service account"
run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
    --member="user:${ORIGINAL_ACCOUNT}" \
    --role="roles/iam.serviceAccountTokenCreator" --project="${PROJECT_ID}" --quiet > /dev/null

echo "[+] Waiting for IAM propagation (60s)..."
sim_sleep 60

# --- EXECUTION ---
echo "[*] Phase 2: Execution (Simulating abuse of valid cloud account via impersonation)..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
echo "[+] Performing discovery actions as the valid account"

# Try with retries for impersonation
for i in {1..5}; do
    echo "[>] Attempt $i: Listing storage buckets (impersonated)..."
    if run_gcloud storage buckets list --project="${PROJECT_ID}" --impersonate-service-account="${SA_EMAIL}" --limit=1; then
        echo "[+] Successfully performed action as impersonated SA."
        break
    else
        echo "[!] Impersonation failed, waiting 20s..."
        sim_sleep 20
    fi
done

# --- VALIDATION ---
echo "[*] Phase 3: Validation (Checking telemetry)..."
echo "[+] Waiting for logs to propagate (30s)..."
sim_sleep 30

echo "[+] Checking Cloud Audit Logs for activity from ${SA_EMAIL}"
# Search for any logs from this SA
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${SA_EMAIL}\" OR protoPayload.authenticationInfo.impersonatedUserEmail=\"${SA_EMAIL}\"" \
    --project="${PROJECT_ID}" --limit=10 --format="table(protoPayload.methodName, protoPayload.resourceName, timestamp)"

# --- TEARDOWN ---
echo "[*] Phase 4: Teardown..."
echo "[+] Deleting service account from GCP"
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}"

echo "====================================================================="
echo "[+] Simulation complete for T1078.004."
echo "====================================================================="
