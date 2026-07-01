#!/usr/bin/env bash
# MITRE ATT&CK Mapping Script
# Technique: T1078 - Valid Accounts
# Tactics: stealth, persistence, privilege-escalation, initial-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.

# Fallback for run_gcloud if common.sh is missing or not sourced

PROJECT_ID=$(run_gcloud config get-value project)
if [ -z "${PROJECT_ID}" ]; then
    echo "[!] Error: PROJECT_ID not found. Please run 'run_gcloud config set project [PROJECT_ID]'"
    exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1078 (Valid Accounts)..."
echo "Project: ${PROJECT_ID}"
echo "Tactics: stealth, persistence, privilege-escalation, initial-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Check for key creation restrictions (prevention of creating persistent valid credentials)
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
# Use an environment variable for ORG_ID if available
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"GetIamPolicy\"" --limit=3 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1078 - Valid Accounts Abuse"
echo "====================================================================="

# --- SETUP ---
SA_NAME="ttp-sim-t1078-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
ORIGINAL_ACCOUNT=$(run_gcloud auth list --filter="status:ACTIVE" --format="value(account)" | head -n 1)

echo "[*] Phase 1: SETUP - Creating a temporary service account for simulation..."
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="TTP Simulation T1078 Valid Accounts" \
    --project "${PROJECT_ID}"

echo "[*] Assigning basic role to the service account..."
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" --quiet > /dev/null

echo "[*] Granting current user impersonation rights on the service account..."
echo "[*] Current User: ${ORIGINAL_ACCOUNT}"
run_gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
    --member="user:${ORIGINAL_ACCOUNT}" \
    --role="roles/iam.serviceAccountTokenCreator" --project="${PROJECT_ID}" --quiet > /dev/null

echo "[*] Waiting for IAM propagation (60s)..."
sleep 60

# --- EXECUTION ---
echo "[*] Phase 2: EXECUTION - Simulating abuse of valid credentials (impersonation)..."

# Adversary action: Using valid account to discover project resources
echo "[>] Listing storage buckets as the valid account..."
for i in {1..5}; do
    if run_gcloud storage buckets list --project="${PROJECT_ID}" --impersonate-service-account="${SA_EMAIL}" --limit=1; then
        echo "[+] Successfully performed action as impersonated SA."
        break
    else
        echo "[!] Impersonation not yet active, waiting 20s (Attempt $i/5)..."
        sleep 20
    fi
done

# Adversary action: Checking IAM policy as the valid account
echo "[>] Checking project IAM policy as the valid account..."
run_gcloud projects get-iam-policy "${PROJECT_ID}" --impersonate-service-account="${SA_EMAIL}" --limit=1 > /dev/null

# --- VALIDATION ---
echo "[*] Phase 3: VALIDATION - Verifying telemetry in Cloud Audit Logs..."
echo "[*] Waiting for logs to propagate (30s)..."
sleep 30

echo "[+] Searching logs for activity related to the simulation..."
# Look for GenerateAccessToken (Admin Activity) and any other activity from the SA or impersonator
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail=\"${ORIGINAL_ACCOUNT}\" AND (protoPayload.methodName:\"GenerateAccessToken\" OR protoPayload.methodName:\"SetIAMPolicy\") OR protoPayload.authenticationInfo.serviceAccountDelegationInfo.principalEmail:\"${ORIGINAL_ACCOUNT}\"" \
    --project="${PROJECT_ID}" --limit=10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] Phase 4: TEARDOWN - Cleaning up temporary resources..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project="${PROJECT_ID}" --quiet

echo ""
echo "[+] T1078 Valid Accounts Simulation and Coverage mapping complete."
echo "====================================================================="
