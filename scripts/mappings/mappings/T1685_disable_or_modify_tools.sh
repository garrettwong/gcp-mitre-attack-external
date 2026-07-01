#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1685 - Disable or Modify Tools
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may disable, degrade, or tamper with security tools or applications (e.g., endpoint detection and response (EDR) tools, intrusion detection systems (IDS), antivirus, logging agents, sensor
# This simulation focuses on disabling a security-related tool in GCP, such as Cloud Asset Inventory feeds which are often used for security monitoring and posture management.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1685 (Disable or Modify Tools)..."
echo "Tactics: defense-impairment"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: There isn't a direct "Disable Asset Inventory" org policy, 
# but we check general security posture policies.
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} 2>/dev/null || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DEFENSE_EVASION\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.serviceName=\"cloudasset.googleapis.com\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1685 - Disable or Modify Tools (Cloud Asset Feed)"
echo "====================================================================="

FEED_ID="ttp-sim-feed-$(date +%s)"
TOPIC_NAME="ttp-sim-topic-$(date +%s)"

# --- SETUP ---
echo "[*] SETUP: Ensuring Cloud Asset API is enabled..."
run_gcloud services enable cloudasset.googleapis.com --project "${PROJECT_ID}" --quiet

echo "[*] SETUP: Creating a temporary Cloud Pub/Sub topic and Asset Feed..."

# Create topic
run_gcloud pubsub topics create "${TOPIC_NAME}" --project "${PROJECT_ID}"

# Create feed
run_gcloud asset feeds create "${FEED_ID}" \
    --project="${PROJECT_ID}" \
    --asset-types="compute.googleapis.com/Instance" \
    --content-type="resource" \
    --pubsub-topic="projects/${PROJECT_ID}/topics/${TOPIC_NAME}"

# --- EXECUTION ---
echo "[*] EXECUTION: Disabling/Modifying the security tool (Cloud Asset Feed)..."

echo "[!] Modifying the feed to change its scope/assets (Impairing visibility)..."
run_gcloud asset feeds update "${FEED_ID}" \
    --project="${PROJECT_ID}" \
    --clear-asset-types

run_gcloud asset feeds update "${FEED_ID}" \
    --project="${PROJECT_ID}" \
    --add-asset-types="compute.googleapis.com/Disk"

echo "[!] Deleting the feed (Disabling the tool)..."
run_gcloud asset feeds delete "${FEED_ID}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Cloud Asset Feed modification/deletion events..."
run_gcloud logging read "protoPayload.serviceName=\"cloudasset.googleapis.com\" AND (protoPayload.methodName:\"UpdateFeed\" OR protoPayload.methodName:\"DeleteFeed\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
run_gcloud asset feeds delete "${FEED_ID}" --project "${PROJECT_ID}" --quiet 2>/dev/null || echo "Feed already deleted."
run_gcloud pubsub topics delete "${TOPIC_NAME}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1685 Simulation and Coverage mapping complete."
