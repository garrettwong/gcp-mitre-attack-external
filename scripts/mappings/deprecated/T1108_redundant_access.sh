#!/usr/bin/env bash
source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1108 - Redundant Access
# Tactics: stealth, persistence
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may maintain more than one way to gain access to a network or system 
# to ensure they can maintain their foothold if one of their access points is 
# discovered and removed. In GCP, this can involve creating additional service 
# account keys or secondary service accounts with similar permissions.
# Note: This technique has been deprecated in newer MITRE ATT&CK versions, 
# but remains relevant for persistence simulation.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1108 (Redundant Access)..."
echo "Tactics: stealth, persistence"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.iam.v1.IAMPolicy.CreateServiceAccountKey\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1108 - Redundant Access"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a primary service account for simulation..."
PRIMARY_SA_NAME="ttp-sim-t1108-p-$(date +%s)"
PRIMARY_SA_EMAIL="${PRIMARY_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

run_gcloud iam service-accounts create "${PRIMARY_SA_NAME}" \
    --display-name="TTP Simulation T1108 Primary" \
    --project "${PROJECT_ID}"

echo "[*] Waiting for service account propagation..."
sim_sleep 10

# --- EXECUTION ---
echo "[*] EXECUTION: Creating redundant access paths..."

# 1. Attempt to create an additional service account key for the primary SA
echo "[*] Attempting to create an additional service account key..."
# Use mktemp so concurrent runs cannot clobber each other's key file.
KEY_FILE=$(mktemp /tmp/t1108_key.XXXXXXXX.json)
if run_gcloud iam service-accounts keys create "${KEY_FILE}" \
    --iam-account="${PRIMARY_SA_EMAIL}" \
    --project "${PROJECT_ID}"; then
    echo "[+] Successfully created a redundant service account key."
else
    echo "[!] Failed to create service account key (likely due to Organization Policy or propagation)."
fi

# 2. Create a secondary service account (Redundant Access)
echo "[*] Creating a secondary service account for redundant access..."
SECONDARY_SA_NAME="ttp-sim-t1108-s-$(date +%s)"
SECONDARY_SA_EMAIL="${SECONDARY_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

run_gcloud iam service-accounts create "${SECONDARY_SA_NAME}" \
    --display-name="TTP Simulation T1108 Secondary" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying redundant access paths..."
echo "Listing keys for primary service account (USER_MANAGED keys indicate redundant access):"
run_gcloud iam service-accounts keys list --iam-account="${PRIMARY_SA_EMAIL}" --project "${PROJECT_ID}" --format="table(keyId, keyType, createdBefore)"

echo "Checking if secondary service account exists:"
run_gcloud iam service-accounts describe "${SECONDARY_SA_EMAIL}" --project "${PROJECT_ID}" --format="value(email)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing redundant access paths and temporary accounts..."
rm -f "${KEY_FILE}"
run_gcloud iam service-accounts delete "${PRIMARY_SA_EMAIL}" --project "${PROJECT_ID}"
run_gcloud iam service-accounts delete "${SECONDARY_SA_EMAIL}" --project "${PROJECT_ID}"

echo ""
echo "[+] T1108 Simulation and Coverage mapping complete."
