#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1538 - Cloud Service Dashboard
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may use a cloud service dashboard GUI with stolen credentials to gain useful information from 
# an operational cloud environment, such as specific services, resources, and features. 
# While this script uses CLI, it simulates the types of enumeration performed when a user navigates 
# the GCP Console (Dashboard).

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1538 (Cloud Service Dashboard)..."
echo "Tactics: discovery"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Constraints that might limit discovery or console access indirectly
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy iam.disableServiceAccountKeyCreation not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"DISCOVERY: IAM_ANOMALY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Dashboard activity often results in many "List" or "Get" calls
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:(\"List\" OR \"Get\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1538 - Cloud Service Dashboard Discovery"
echo "====================================================================="

# --- SETUP ---
# No specific setup required for read-only discovery, but we ensure we have a project context.
echo "[*] SETUP: Verifying environment..."
if [ -z "${PROJECT_ID}" ]; then
    echo "[!] PROJECT_ID is not set. Please set PROJECT_SECURE or configure run_gcloud default project."
    exit 1
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Simulating Console/Dashboard navigation (Discovery)..."

echo "1. Enumerating Project Metadata..."
run_gcloud projects describe "${PROJECT_ID}" --quiet

echo "2. Enumerating Enabled Services (High-level Dashboard View)..."
run_gcloud services list --enabled --project "${PROJECT_ID}" --limit 20 --quiet

echo "3. Enumerating IAM Policies (Permissions view)..."
run_gcloud projects get-iam-policy "${PROJECT_ID}" --limit 20 --quiet

echo "4. Enumerating Compute Engine Resources (Dashboard Overview)..."
run_gcloud compute instances list --project "${PROJECT_ID}" --limit 10 --quiet
run_gcloud compute networks list --project "${PROJECT_ID}" --limit 10 --quiet

echo "5. Enumerating Storage Resources..."
run_gcloud storage buckets list --project "${PROJECT_ID}" --limit 10 --quiet

echo "6. Enumerating App Engine/Cloud Run..."
run_gcloud run services list --project "${PROJECT_ID}" --limit 10 --quiet 2>/dev/null || echo "Cloud Run API not enabled or no services."

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "Checking Data Access logs (if enabled) or Activity logs for discovery patterns..."
# Note: Simple List/Get calls often require DATA_READ audit logs to be enabled for full visibility.
# Activity logs capture more significant management events.
run_gcloud logging read "protoPayload.authenticationInfo.principalEmail:\"$(run_gcloud config get-value account)\" AND (protoPayload.methodName:\"List\" OR protoPayload.methodName:\"Get\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: No temporary resources to clean up."

echo ""
echo "[+] T1538 Simulation and Coverage mapping complete."
