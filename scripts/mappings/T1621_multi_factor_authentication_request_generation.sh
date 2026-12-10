#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1621 - Multi-Factor Authentication Request Generation
# Tactics: credential-access
# 
# Description:
# Adversaries may attempt to bypass multi-factor authentication (MFA) mechanisms and gain access to accounts by generating MFA requests sent to users.
# This technique is often referred to as "MFA Bombing" or "MFA Fatigue".
#
# This script simulates the generation of multiple MFA requests to demonstrate 
# detection and telemetry coverage in GCP.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1621 (Multi-Factor Authentication Request Generation)..."
echo "Tactics: credential-access"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# --- 1. Setup ---
# Real mode needs an Identity Platform project you own: an API key and a
# test phone number configured under Identity Platform > Settings, so no
# real phone receives codes. Without them the attack step is skipped:
# requests with an invalid key are rejected before they are audit-logged.
API_KEY="${IDENTITY_PLATFORM_API_KEY:-}"
TEST_PHONE="${MFA_TEST_PHONE:-+15555550100}"

# --- 2. Execution ---
if [ -z "${API_KEY}" ] && [ "${SIMULATE_GCP}" != "true" ]; then
    echo "[!] Skipping execution: set IDENTITY_PLATFORM_API_KEY (and MFA_TEST_PHONE, a test number"
    echo "    configured in Identity Platform) to send verification codes in a test project."
else
    echo "[*] Requesting 5 verification codes for ${TEST_PHONE} (MFA request flooding)..."
    for i in {1..5}; do
        echo "[!] Request $i"
        # Real projects may also require a reCAPTCHA token; the request is
        # then rejected, and audit-logged only if it reached the API.
        run_cmd curl -s -X POST "https://identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=${API_KEY:-simulated-key}" \
            -H "Content-Type: application/json" \
            -d "{\"phoneNumber\":\"${TEST_PHONE}\"}" > /dev/null || true
        sim_sleep 1
    done
fi

# --- 3. Prevention / Organization Policies ---
echo "[*] Checking associated Organization Policies..."
# MFA is often enforced via Org Policies or Identity Platform settings.
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy check complete."

# --- 4. Detection / Security Command Center (SCC) ---
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  query_scc_findings
else
  echo "ORG_ID not set, skipping SCC query."
fi

# --- 5. Telemetry / Cloud Audit Logs (Validation) ---
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry

# --- 6. Teardown ---
echo "[*] Cleaning up simulation environment..."
# No resources created, so just a message.
echo "[+] Simulation teardown complete."

echo "====================================================================="
echo "[+] Coverage mapping and simulation complete for T1621."
echo "====================================================================="
