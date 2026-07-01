#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1562.001 - Disable or Modify Tools
# Tactics: defense-evasion
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. 
# In GCP, this can include disabling logging sinks, removing security-related IAM roles, or modifying firewall rules.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1562.001 (Disable or Modify Tools)..."
echo "Tactics: defense-evasion"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Example: Check if there's a policy that might restrict modifying logging sinks or other security tools
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DEFENSE_EVASION: LOGGING_SINK_MODIFIED\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.UpdateSink\" OR protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.DeleteSink\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1562.001 - Disable or Modify Tools (Logging Sink)"
echo "====================================================================="

# --- SETUP ---
SINK_NAME="ttp-sim-sink-$(date +%s)"
echo "[*] SETUP: Creating a temporary logging sink for simulation: ${SINK_NAME}"

run_gcloud logging sinks create "${SINK_NAME}" \
    storage.googleapis.com/projects/${PROJECT_ID}/buckets/non-existent-bucket \
    --log-filter="severity>=ERROR" \
    --project "${PROJECT_ID}" --quiet || echo "Sink creation failed (expected if bucket doesn't exist, but sink metadata should be created)"

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying/Disabling the security tool (Logging Sink)..."

echo "Disabling the sink by updating it with an empty filter or invalid configuration (simulating suppression)..."
run_gcloud logging sinks update "${SINK_NAME}" \
    --log-filter="logName=\"disabled-by-simulation\"" \
    --project "${PROJECT_ID}"

echo "Alternatively, deleting the sink..."
run_gcloud logging sinks delete "${SINK_NAME}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Sink Modification/Deletion events..."
run_gcloud logging read "protoPayload.methodName=(\"google.logging.v2.ConfigServiceV2.UpdateSink\" OR \"google.logging.v2.ConfigServiceV2.DeleteSink\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Ensuring temporary sink is removed (if not already deleted)..."
run_gcloud logging sinks delete "${SINK_NAME}" --project "${PROJECT_ID}" --quiet 2>/dev/null || echo "Sink already deleted."

echo ""
echo "[+] T1562.001 Simulation and Coverage mapping complete."
