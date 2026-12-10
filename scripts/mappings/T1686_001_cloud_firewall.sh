#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1686.001 - Cloud Firewall
# Tactics: defense-impairment
# 
# Description:
# Adversaries may disable or modify a firewall within a cloud environment to bypass controls.
# This script actively simulates this by creating a highly permissive firewall rule, 
# validates that Cloud Audit Logging recorded the event, and then cleans up.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
NETWORK_NAME="default"
RULE_NAME="mitre-test-t1686-001-$(date +%s)"
CREATED_NETWORK=false

echo "====================================================================="
echo "Active Simulation for T1686.001 (Cloud Firewall)..."
echo "Tactics: defense-impairment"
echo "====================================================================="

# Setup cleanup trap to ensure resources are deleted
cleanup() {
    echo "[*] Phase 3: Teardown - Cleaning up firewall rule ${RULE_NAME}..."
    run_gcloud compute firewall-rules delete "${RULE_NAME}" --project="${PROJECT_ID}" || true
    
    if [ "$CREATED_NETWORK" = true ]; then
        echo "[*] Cleaning up temporary 'default' network created for this test..."
        run_gcloud compute networks delete "${NETWORK_NAME}" --project="${PROJECT_ID}" || true
    fi
}
trap cleanup EXIT

# 0. Infrastructure Check/Setup
if ! run_gcloud compute networks describe "${NETWORK_NAME}" --project="${PROJECT_ID}" &>/dev/null; then
    echo "[*] Default network not found. Creating temporary auto-mode VPC..."
    run_gcloud compute networks create "${NETWORK_NAME}" \
        --project="${PROJECT_ID}" \
        --subnet-mode=auto \
        --bgp-routing-mode=regional
    CREATED_NETWORK=true
    echo "[*] Waiting for network to initialize (10s)..."
    sim_sleep 10
fi

# 1. Execution
echo "[*] Phase 1: Execution - Creating permissive firewall rule (${RULE_NAME})..."
run_gcloud compute firewall-rules create "${RULE_NAME}" \
    --project="${PROJECT_ID}" \
    --network="${NETWORK_NAME}" \
    --allow=tcp:22,tcp:3389 \
    --source-ranges=0.0.0.0/0 \
    --direction=INGRESS \
    --description="MITRE ATT&CK T1686.001 Simulation"

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
sim_sleep 15

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for creation event..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.firewalls.insert\" AND protoPayload.resourceName:\"${RULE_NAME}\""

echo "[*] Querying Cloud Logging..."
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=1

echo "[+] Active simulation execution and validation complete."
