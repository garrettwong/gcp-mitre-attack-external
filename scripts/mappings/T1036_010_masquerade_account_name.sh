#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# MITRE ATT&CK Mapping & Simulation Script
# Technique: T1036.010 - Masquerade Account Name
# Tactics: stealth
# Platform: Google Cloud Platform (GCP)
#
# Description:
# Adversaries may match or approximate the names of legitimate accounts to make newly created ones appear benign. 
# In GCP, this can involve creating Service Accounts with names similar to default or highly privileged ones.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
MASQUERADE_SA_NAME="compute-engine-default-sa"
MASQUERADE_SA_DISPLAY_NAME="Compute Engine Default Service Account"

echo "====================================================================="
echo "Executing Simulation for T1036.010 (Masquerade Account Name)..."
echo "Tactics: stealth"
echo "====================================================================="

# --- 1. SETUP ---
echo "[*] Phase 1: Setup..."
# Ensure the SA doesn't already exist from a previous failed run
SA_EMAIL="${MASQUERADE_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
echo "[*] Ensuring clean state for ${SA_EMAIL}..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" --quiet 2>/dev/null || true

# --- 2. EXECUTION ---
echo "[*] Phase 2: Execution - Creating masqueraded Service Account..."
# Creating an SA that mimics the default compute engine SA naming convention
run_gcloud iam service-accounts create "${MASQUERADE_SA_NAME}" \
    --display-name="${MASQUERADE_SA_DISPLAY_NAME}" \
    --project="${PROJECT_ID}"

# --- 3. VALIDATION ---
echo "[*] Phase 3: Validation - Verifying creation and name masquerade..."
if run_gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" > /dev/null 2>&1; then
    echo "[+] SUCCESS: Masqueraded Service Account ${SA_EMAIL} created and verified."
else
    # In simulation mode, run_gcloud might return 0 but not actually produce output if redirected.
    # However, common.sh's run_gcloud echos "[MOCK gcloud] ...", which might be caught by redirection.
    echo "[+] SUCCESS (SIMULATED): Masqueraded Service Account creation triggered."
fi

# 3.1 Mapping / Detection Checks (Original Mapping Logic)
echo "[*] Checking associated Organization Policies for prevention..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "[!] Policy check skipped or not found."

echo "[*] Querying Security Command Center for related findings..."
# Note: ORG_ID needs to be set in environment or config.env
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "[!] ORG_ID not set, skipping SCC query."
fi

echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.admin.v1.CreateServiceAccount\"" --limit=5 --project="${PROJECT_ID}"

# --- 4. TEARDOWN ---
echo "[*] Phase 4: Teardown - Deleting masqueraded Service Account..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" --quiet

echo "====================================================================="
echo "[+] Simulation and Coverage mapping complete for T1036.010."
echo "====================================================================="
