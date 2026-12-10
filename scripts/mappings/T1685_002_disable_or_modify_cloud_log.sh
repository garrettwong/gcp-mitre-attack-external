#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1685.002 - Disable or Modify Cloud Log
# Tactics: defense-impairment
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
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} 2>/dev/null || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  query_scc_findings
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1685.002 - Disable or Modify Cloud Log"
echo "====================================================================="

# --- SETUP ---
# The policy is edited with jq rather than rebuilt by hand, so its version,
# conditional bindings and etag survive. The original policy is restored on
# exit, including when a later step fails.
echo "[*] SETUP: Backing up current IAM policy..."
ORIGINAL_POLICY="iam_policy_backup_$(date +%s).json"
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format=json > "${ORIGINAL_POLICY}"

restore_policy() {
    echo "[*] TEARDOWN: Restoring the original IAM policy (audit configuration included)..."
    local latest_etag
    latest_etag=$(run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="value(etag)")
    jq --arg etag "${latest_etag}" '.etag = $etag' "${ORIGINAL_POLICY}" > restore_policy.json
    run_gcloud projects set-iam-policy "${PROJECT_ID}" restore_policy.json --quiet
    rm -f "${ORIGINAL_POLICY}" working_policy.json restore_policy.json
}
trap restore_policy EXIT

# There must be a Data Access audit config to disable; if the project has
# none, enable one for Cloud Storage first (removed again on restore).
cp "${ORIGINAL_POLICY}" working_policy.json
if [ "$(jq '(.auditConfigs // []) | length > 0' working_policy.json)" != "true" ]; then
    echo "[*] No audit configs found. Enabling Data Access logs for storage.googleapis.com first..."
    jq '.auditConfigs = [{"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]' \
        "${ORIGINAL_POLICY}" > working_policy.json
    run_gcloud projects set-iam-policy "${PROJECT_ID}" working_policy.json --quiet
    run_gcloud projects get-iam-policy "${PROJECT_ID}" --format=json > working_policy.json
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Removing every audit config (disables Data Access logs)..."
jq '.auditConfigs = []' working_policy.json > disable_audit.json
mv disable_audit.json working_policy.json
echo "[!] Applying policy with disabled Audit Logs..."
run_gcloud projects set-iam-policy "${PROJECT_ID}" working_policy.json --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying IAM Audit Configuration..."
# Should return null or []
run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json" | jq '.auditConfigs'

echo "Waiting 10 seconds for logs to propagate..."
sim_sleep 10
echo "Checking logs for SetIamPolicy events..."
run_gcloud logging read "protoPayload.methodName=\"SetIamPolicy\"" \
    --project "${PROJECT_ID}" --limit 3 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
# Handled by the restore_policy EXIT trap.

echo ""
echo "[+] T1685.002 Simulation and Coverage mapping complete."
