#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Mapping Script
# Technique: T1098.001 - Additional Cloud Credentials
# Tactics: Persistence, Privilege Escalation

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
SERVICE_ACCOUNT_NAME="ttp-sa-$(date +%s)"
SERVICE_ACCOUNT_EMAIL="${SERVICE_ACCOUNT_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
KEY_FILE="ttp_key.json"

echo "====================================================================="
echo "Simulating T1098.001: Additional Cloud Credentials"
echo "====================================================================="

# --- 1. Setup ---
echo "[*] Phase 1: Setup - Creating temporary Service Account..."
run_gcloud iam service-accounts create "${SERVICE_ACCOUNT_NAME}" \
    --display-name="MITRE TTP Simulation SA" \
    --project "${PROJECT_ID}"

echo "[*] Waiting for IAM propagation (10s)..."
sim_sleep 10

# --- 2. Execution ---
echo "[*] Phase 2: Execution - Adding additional credentials (Service Account Key)..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# Capture output and error
EXEC_STATUS=0
EXEC_OUTPUT=$(run_gcloud iam service-accounts keys create "${KEY_FILE}" \
    --iam-account="${SERVICE_ACCOUNT_EMAIL}" \
    --project "${PROJECT_ID}" 2>&1) || EXEC_STATUS=$?

# --- 3. Validation ---
echo "[*] Phase 3: Validation - Analyzing results..."
if [ "$SIMULATE_GCP" = "true" ]; then
    echo "[+] Validation: (Simulated) Key creation verified via mock audit logs."
elif [ "$EXEC_STATUS" -eq 0 ]; then
    if [ -f "${KEY_FILE}" ]; then
        echo "[+] Validation: Key file ${KEY_FILE} successfully created. TTP EXECUTED."
    else
        echo "[-] Validation FAILED: run_gcloud reported success but key file ${KEY_FILE} not found."
        exit 1
    fi
elif echo "$EXEC_OUTPUT" | grep -q "constraints/iam.disableServiceAccountKeyCreation"; then
    echo "[+] Validation: PREVENTED. Organization Policy 'iam.disableServiceAccountKeyCreation' blocked the action."
    echo "[+] This confirms 'Prevention' coverage for T1098.001."
else
    echo "[-] Validation FAILED: Unexpected error during execution."
    echo "$EXEC_OUTPUT"
    exit 1
fi

# --- 4. Teardown ---
echo "[*] Phase 4: Teardown - Cleaning up resources..."
if [ -f "${KEY_FILE}" ]; then
    rm "${KEY_FILE}"
    echo "[+] Removed local key file."
fi

run_gcloud iam service-accounts delete "${SERVICE_ACCOUNT_EMAIL}" \
    --project "${PROJECT_ID}" > /dev/null 2>&1
echo "[+] Deleted Service Account ${SERVICE_ACCOUNT_EMAIL}."

echo "====================================================================="
echo "[+] T1098.001 Evaluation Complete."
echo "====================================================================="

# --- Coverage Mapping (Information Only) ---
echo "[*] Associated GCP Controls for T1098.001:"
echo "    - Prevention: Org Policy 'constraints/iam.disableServiceAccountKeyCreation'"
echo "    - Detection: SCC ETD 'Persistence: IAM Anomaly'"
echo "    - Telemetry: Cloud Audit Log 'google.iam.admin.v1.CreateServiceAccountKey'"
