#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1562.007 - Disable or Modify Cloud Firewall
# Tactics: defense-evasion
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may disable or modify a firewall within a cloud environment to bypass 
# controls that limit access to cloud resources. In GCP, this involves modifying 
# VPC firewall rules or Hierarchical Firewall Policies.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1562.007 (Disable or Modify Cloud Firewall)..."
echo "Tactics: defense-evasion"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Example: Check for restricted VPC peering or other network-related policies
run_gcloud org-policies describe constraints/compute.restrictVpcPeering --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DEFENSE_EVASION: FIREWALL_MODIFIED\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"compute.firewalls.patch\" OR protoPayload.methodName:\"compute.firewalls.delete\" OR protoPayload.methodName:\"compute.firewalls.insert\")" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1562.007 - Disable or Modify Cloud Firewall"
echo "====================================================================="

# --- SETUP ---
FIREWALL_NAME="ttp-sim-firewall-$(date +%s)"
echo "[*] SETUP: Creating a temporary firewall rule for simulation: ${FIREWALL_NAME}"

run_gcloud compute firewall-rules create "${FIREWALL_NAME}" \
    --direction=INGRESS \
    --priority=1000 \
    --network=default \
    --action=ALLOW \
    --rules=tcp:8080 \
    --source-ranges=0.0.0.0/0 \
    --project "${PROJECT_ID}" --quiet

# --- EXECUTION ---
echo "[*] EXECUTION: Modifying/Disabling the Cloud Firewall rule..."

echo "Disabling the firewall rule..."
run_gcloud compute firewall-rules update "${FIREWALL_NAME}" \
    --disabled \
    --project "${PROJECT_ID}"

echo "Alternatively, modifying the rule to be more permissive (simulating modification)..."
run_gcloud compute firewall-rules update "${FIREWALL_NAME}" \
    --rules=all \
    --source-ranges=0.0.0.0/0 \
    --project "${PROJECT_ID}"

echo "Finally, deleting the firewall rule (common way to 'disable' protection)..."
run_gcloud compute firewall-rules delete "${FIREWALL_NAME}" --project "${PROJECT_ID}" --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Firewall Modification/Deletion events..."
run_gcloud logging read "protoPayload.methodName:\"compute.firewalls\" AND resource.type=\"gce_firewall_rule\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Ensuring temporary firewall rule is removed (if not already deleted)..."
run_gcloud compute firewall-rules delete "${FIREWALL_NAME}" --project "${PROJECT_ID}" --quiet 2>/dev/null || echo "Firewall rule already deleted."

echo ""
echo "[+] T1562.007 Simulation and Coverage mapping complete."
