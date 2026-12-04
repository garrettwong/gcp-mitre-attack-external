#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1020.001 - Traffic Duplication
# Tactics: exfiltration
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may leverage traffic mirroring in order to automate data exfiltration over compromised infrastructure. Traffic mirroring is a native feature for some devices, often used for network analys
# ... (truncated)
#
# This script maps Google Cloud controls, telemetry, and policies 
# to demonstrate coverage for this specific TTP.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1020.001 (Traffic Duplication)..."
echo "Tactics: exfiltration"
echo "====================================================================="

# 1. Prevention / Organization Policies (If Applicable)
# Map to relevant org policies (e.g. constraints/compute.disableSerialPortAccess)
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}"

# 2. Detection / Security Command Center (SCC)
# Map to SCC Premium findings (e.g., Event Threat Detection, Container Threat Detection)
echo "[*] Querying Security Command Center for related findings..."
run_gcloud scc findings list "${ORG_ID}" --location=global \
  --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
  --limit=5

# 3. Telemetry / Cloud Audit Logs
# Map to Cloud Logging queries for hunt/investigation
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read 'logName="projects/'"${PROJECT_ID}"'/logs/cloudaudit.googleapis.com%2Factivity" AND protoPayload.methodName="google.compute.v1.Instances.Insert"' --limit=5

echo "[+] Coverage mapping complete for T1020.001."
