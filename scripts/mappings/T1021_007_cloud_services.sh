#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1021.007 - Cloud Services
# Tactics: lateral-movement
# 
# Description:
# Adversaries may use valid credentials to interact with cloud services for
# lateral movement. In GCP, a common vector is enabling the Interactive Serial Console
# (serial-port-enable=true) on a project or instance to gain out-of-band console access,
# or to pivot to other environments.
# 
# This script simulates this by enabling the serial console at the project level,
# validating the Cloud Audit Log, and then restoring the original configuration.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Active Simulation for T1021.007 (Cloud Services)..."
echo "Tactics: lateral-movement"
echo "====================================================================="

# 0. Setup / State Check
echo "[*] Phase 0: Setup - Checking existing serial-port-enable metadata..."
EXISTING_VALUE=$(run_gcloud compute project-info describe --project="${PROJECT_ID}" --format="value(commonInstanceMetadata.items.serial-port-enable)") || true
echo "    Current value: '${EXISTING_VALUE:-None}'"

# Setup cleanup trap to ensure the original state is restored
cleanup() {
    echo "[*] Phase 3: Teardown - Restoring original serial-port-enable state..."
    if [ -z "${EXISTING_VALUE}" ]; then
        run_gcloud compute project-info remove-metadata --keys=serial-port-enable --project="${PROJECT_ID}" || true
    else
        run_gcloud compute project-info add-metadata --metadata=serial-port-enable="${EXISTING_VALUE}" --project="${PROJECT_ID}" --quiet || true
    fi
}
trap cleanup EXIT

# 1. Execution
echo "[*] Phase 1: Execution - Enabling project-wide Serial Console access..."
run_gcloud compute project-info add-metadata --metadata=serial-port-enable=true --project="${PROJECT_ID}" --quiet

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
sim_sleep 15

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for metadata update..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.projects.setCommonInstanceMetadata\""

echo "[*] Querying Cloud Logging..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=1

echo "[+] Active simulation execution and validation complete."
