#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# jq is load-bearing in this script (it parses and rewrites IAM policy JSON).
require_cmd jq
# MITRE ATT&CK Mapping Script
# Technique: T1685.002 - Disable or Modify Cloud Log
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may disable or modify cloud logging capabilities and integrations to limit 
# what data is collected on their activities and avoid detection. 
# In GCP, this can involve modifying IAM Audit Configurations to disable Data Access logs.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1685.002 (Disable or Modify Cloud Log)..."
echo "Tactics: defense-impairment"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DEFENSE_EVASION: LOGGING_CONFIGURATION_MODIFIED\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"SetIamPolicy\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1685.002 - Disable or Modify Cloud Log"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Backing up current IAM policy..."
POLICY_FILE="iam_policy_backup_$(date +%s).json"
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format=json > "${POLICY_FILE}"

# Ensure there is at least one audit config to disable (for simulation purposes)
# If auditConfigs is null or empty, we'll add a dummy one first so we can 'disable' it.
HAS_AUDIT=$(jq '.auditConfigs | length > 0' "${POLICY_FILE}") || true
if [ "$HAS_AUDIT" != "true" ]; then
    echo "[*] No audit configs found. Adding a dummy audit config for simulation..."
    cat <<EOF > dummy_audit.json
{
  "auditConfigs": [
    {
      "auditLogConfigs": [
        { "logType": "DATA_READ" },
        { "logType": "DATA_WRITE" }
      ],
      "service": "storage.googleapis.com"
    }
  ],
  "bindings": $(jq '.bindings' "${POLICY_FILE}"),
  "etag": $(jq '.etag' "${POLICY_FILE}")
}
EOF
    run_gcloud projects set-iam-policy "${PROJECT_ID}" dummy_audit.json --quiet
    # Update backup and policy file to reflect the new state
    run_gcloud projects get-iam-policy "${PROJECT_ID}" --format=json > "${POLICY_FILE}"
    rm dummy_audit.json
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying IAM Audit Configuration to disable Data Access logs..."

# Create policy with empty auditConfigs
CURRENT_ETAG=$(jq -r '.etag' "${POLICY_FILE}")
cat <<EOF > disable_audit.json
{
  "auditConfigs": [],
  "bindings": $(jq '.bindings' "${POLICY_FILE}"),
  "etag": "${CURRENT_ETAG}"
}
EOF

echo "[!] Applying policy with disabled Audit Logs..."
run_gcloud projects set-iam-policy "${PROJECT_ID}" disable_audit.json --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying IAM Audit Configuration..."
# Should return null or []
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" | jq '.auditConfigs'

echo "Waiting 10 seconds for logs to propagate..."
sleep 10
echo "Checking logs for SetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName=\"SetIamPolicy\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Restoring original IAM policy..."
# Important: Get the LATEST etag before restoring
LATEST_ETAG=$(run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="value(etag)")
jq --arg etag "${LATEST_ETAG}" '.etag = $etag' "${POLICY_FILE}" > restore_policy.json
run_gcloud projects set-iam-policy "${PROJECT_ID}" restore_policy.json --quiet

rm "${POLICY_FILE}" disable_audit.json restore_policy.json

echo ""
echo "[+] T1685.002 Simulation and Coverage mapping complete."
