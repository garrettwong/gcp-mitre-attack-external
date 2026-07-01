#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1562 - Impair Defenses
# Tactics: defense-evasion
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. 
# This can involve impairing preventative defenses such as firewalls or security logging.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
NETWORK_NAME=$(run_gcloud compute networks list --limit=1 --format="value(name)")

echo "====================================================================="
echo "Evaluating GCP Coverage for T1562 (Impair Defenses)..."
echo "Tactics: defense-evasion"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project ${PROJECT_ID} 2>/dev/null || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DEFENSE_EVASION\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"compute.firewalls\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1562 - Impair Defenses (Firewall Rule Deletion)"
echo "====================================================================="

# --- SETUP ---
RULE_NAME="ttp-sim-firewall-$(date +%s)"
echo "[*] SETUP: Creating a temporary firewall rule for simulation: ${RULE_NAME}"

run_gcloud compute firewall-rules create "${RULE_NAME}" \
    --network="${NETWORK_NAME}" \
    --allow=tcp:8080 \
    --description="Temporary rule for T1562 simulation" \
    --project "${PROJECT_ID}" --quiet

# --- EXECUTION ---
echo "[*] EXECUTION: Impairing defenses (Deleting the firewall rule)..."
run_gcloud compute firewall-rules delete "${RULE_NAME}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for Firewall Rule Deletion event..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.firewalls.delete\" AND protoPayload.resourceName:\"${RULE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Ensuring temporary firewall rule is removed..."
run_gcloud compute firewall-rules delete "${RULE_NAME}" --project "${PROJECT_ID}" --quiet 2>/dev/null || echo "Rule already deleted."

echo ""
echo "[+] T1562 Simulation and Coverage mapping complete."
