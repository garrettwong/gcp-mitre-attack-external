#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1518.001 - Security Software Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to get a listing of security software, configurations, defensive tools, and sensors 
# that are installed on a system or in a cloud environment. In GCP, this includes discovery of 
# Cloud Armor policies, Security Command Center settings, and other security-related configurations.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1518.001 (Security Software Discovery)..."
echo "Tactics: discovery"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Check for policies that might restrict visibility or usage of security tools
run_gcloud org-policies describe constraints/compute.disableGuestAttributesAccess --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: SECURITY_SOFTWARE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"SecurityPolicies.List\" OR protoPayload.methodName:\"SecurityPolicies.Get\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1518.001 - Security Software Discovery"
echo "====================================================================="

# --- SETUP ---
POLICY_NAME="ttp-sim-security-policy-$(date +%s)"
echo "[*] SETUP: Creating a temporary Cloud Armor security policy: ${POLICY_NAME}"

run_gcloud compute security-policies create "${POLICY_NAME}" \
    --description="TTP Simulation Security Policy" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Security Software/Configuration discovery..."

echo "Listing Cloud Armor security policies..."
run_gcloud compute security-policies list --project "${PROJECT_ID}"

echo "Describing the newly created security policy..."
run_gcloud compute security-policies describe "${POLICY_NAME}" --project "${PROJECT_ID}"

if [ -n "${ORG_ID}" ]; then
  echo "Listing SCC sources (Discovery of security sensor configuration)..."
  run_gcloud scc sources list "${ORG_ID}" --limit 5
fi

echo "Listing firewall rules with 'security' or 'fw' in the name..."
run_gcloud compute firewall-rules list --project "${PROJECT_ID}" --filter="name~'security' OR name~'fw'" --limit 10

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Security Policy activity (Insert/List/Delete)..."
run_gcloud logging read "protoPayload.serviceName:\"compute.googleapis.com\" AND \
    protoPayload.methodName:(\"v1.compute.securityPolicies.insert\" OR \
    \"v1.compute.securityPolicies.delete\" OR \
    \"v1.compute.securityPolicies.list\" OR \
    \"SecurityPolicies.List\") AND \
    resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 5 \
    --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary security policy..."
run_gcloud compute security-policies delete "${POLICY_NAME}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1518.001 Simulation and Coverage mapping complete."
