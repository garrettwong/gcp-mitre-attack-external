#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1562.008 - Disable or Modify Cloud Logs
# Tactics: defense-evasion
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may modify and/or disable cloud logging capabilities to avoid detection. 
# In GCP, this can include disabling or deleting logging sinks, or modifying logging configurations.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1562.008 (Disable or Modify Cloud Logs)..."
echo "Tactics: defense-evasion"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# No specific "disable logging" policy, but we can check related IAM policies
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} 2>/dev/null || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND (category=\"DEFENSE_EVASION: LOGGING_SINK_MODIFIED\" OR category=\"DEFENSE_EVASION: LOGGING_SINK_DELETED\")" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.UpdateSink\" OR protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.DeleteSink\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1562.008 - Disable or Modify Cloud Logs"
echo "====================================================================="

# --- SETUP ---
SINK_NAME="ttp-sim-cloud-log-sink-$(date +%s)"
echo "[*] SETUP: Creating a temporary logging sink for simulation: ${SINK_NAME}"

# We'll point it to a dummy destination. 
# Note: Creating a sink usually requires a valid destination, but for metadata simulation, 
# even a failed creation or a sink pointing to a black hole can be relevant.
# We'll use a pubsub topic for this example as it's easy to create.
TOPIC_NAME="ttp-sim-topic-$(date +%s)"
run_gcloud pubsub topics create "${TOPIC_NAME}" --project "${PROJECT_ID}"

run_gcloud logging sinks create "${SINK_NAME}" \
    pubsub.googleapis.com/projects/${PROJECT_ID}/topics/${TOPIC_NAME} \
    --log-filter="severity>=ERROR" \
    --project "${PROJECT_ID}" --quiet

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying/Disabling the Cloud Logging sink..."

echo "1. Updating the sink to filter out all logs (disabling effectively)..."
run_gcloud logging sinks update "${SINK_NAME}" \
    --log-filter="logName=\"disabled-by-simulation\"" \
    --project "${PROJECT_ID}"

echo "2. Deleting the sink..."
run_gcloud logging sinks delete "${SINK_NAME}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for Sink Modification/Deletion events..."
run_gcloud logging read "protoPayload.methodName=(\"google.logging.v2.ConfigServiceV2.UpdateSink\" OR \"google.logging.v2.ConfigServiceV2.DeleteSink\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gcloud logging sinks delete "${SINK_NAME}" --project "${PROJECT_ID}" --quiet 2>/dev/null
run_gcloud pubsub topics delete "${TOPIC_NAME}" --project "${PROJECT_ID}" --quiet 2>/dev/null

echo ""
echo "[+] T1562.008 Simulation and Coverage mapping complete."
