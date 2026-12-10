#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1059.009 - Command and Scripting Interpreter: Cloud API
# Tactics: execution
# 
# Description:
# Adversaries may abuse cloud APIs to execute malicious commands. APIs available in 
# cloud environments provide various functionalities and are a feature-rich method 
# for programmatic access to nearly all resources.
#
# In GCP, the 'run_gcloud' CLI is essentially a wrapper around these APIs. This script 
# simulates API abuse by programmatically creating a harmless Service Account Key 
# (a common adversary action via the IAM API), validating the Cloud Audit Log, and 
# then deleting the key.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
SA_NAME="mitre-test-sa-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
KEY_FILE=$(mktemp "/tmp/${SA_NAME}-key.XXXXXXXX.json")

echo "====================================================================="
echo "Active Simulation for T1059.009 (Cloud API Abuse)..."
echo "Tactics: execution"
echo "====================================================================="

# Setup cleanup trap to ensure the SA and Key are deleted
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up Service Account and Key..."
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" || true
    rm -f "${KEY_FILE}"
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Creating a temporary Service Account for the test..."
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="MITRE ATT&CK T1059.009 Simulation SA" \
    --project="${PROJECT_ID}"

# Give IAM a few seconds to propagate
echo "[*] Waiting for IAM propagation (5s)..."
sim_sleep 5

# 1. Execution (The Attack Simulation via Cloud API)
echo "[*] Phase 1: Execution - Simulating API abuse (creating SA Key via API)..."
# Under the hood, this run_gcloud command makes a POST request to the IAM credentials API
run_gcloud iam service-accounts keys create "${KEY_FILE}" \
    --iam-account="${SA_EMAIL}" \
    --project="${PROJECT_ID}"

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
sim_sleep 15

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for API execution event..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# Query looks for the API call. Since Org Policy blocks it, we check for the attempt regardless of status.
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccountKey\""

echo "[*] Querying Cloud Logging..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=1

echo "[+] Active simulation execution and validation complete."
