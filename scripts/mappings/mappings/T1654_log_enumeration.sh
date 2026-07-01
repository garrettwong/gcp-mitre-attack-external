#!/usr/bin/env bash

source "$(dirname "$0")/../../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1654 - Log Enumeration
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may enumerate system and service logs to find useful data. These logs may highlight various types of valuable insights for an adversary, such as user authentication records (Account Discovery), sensitive configuration data, or indicators of security software.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1654 (Log Enumeration)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# No specific org policy directly prevents log enumeration if the user has permissions, 
# but constraints on logging might be relevant.
run_gcloud org-policies describe constraints/compute.disableSerialPortLogging --project ${PROJECT_ID} || echo "Policy constraints/compute.disableSerialPortLogging not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: LOG ENUMERATION\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.ListSinks\" OR protoPayload.methodName=\"google.logging.v2.LoggingServiceV2.ListLogs\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1654 - Log Enumeration"
echo "====================================================================="

# --- SETUP ---
SINK_NAME="ttp-sim-t1654-sink-$(date +%s)"
echo "[*] SETUP: Creating a temporary log sink for simulation: ${SINK_NAME}"

run_gcloud logging sinks create "${SINK_NAME}" \
    storage.googleapis.com/example-bucket \
    --log-filter="severity>=ERROR" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Log Enumeration..."

echo "Listing all log sinks in the project..."
run_gcloud logging sinks list --project "${PROJECT_ID}"

echo "Listing all available logs in the project..."
run_gcloud logging logs list --project "${PROJECT_ID}" --limit 10

echo "Listing log buckets..."
# Note: buckets are regional, but we can try global or a specific one if known.
run_gcloud logging buckets list --location=global --project "${PROJECT_ID}"

echo "Searching logs for interesting keywords (e.g., 'password', 'key', 'secret')..."
# This is a common adversary action within logs
run_gcloud logging read "textPayload:password OR jsonPayload.message:password OR textPayload:key OR textPayload:secret" --limit 5 --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "Checking Admin Activity logs for Log Enumeration related actions (Sinks)..."
run_gcloud logging read "protoPayload.methodName=\"google.logging.v2.ConfigServiceV2.ListSinks\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo "Checking Data Access logs (if enabled) for Log Enumeration related actions..."
run_gcloud logging read "protoPayload.serviceName=\"logging.googleapis.com\" AND (protoPayload.methodName=\"google.logging.v2.LoggingServiceV2.ListLogs\" OR protoPayload.methodName=\"google.logging.v2.LoggingServiceV2.ListLogEntries\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary log sink..."
run_gcloud logging sinks delete "${SINK_NAME}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1654 Simulation and Coverage mapping complete."
