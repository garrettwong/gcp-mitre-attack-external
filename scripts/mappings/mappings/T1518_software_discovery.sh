#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1518 - Software Discovery
# Tactics: discovery
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to get a listing of software and software versions that are installed on a system or in a cloud environment. 
# In GCP, this includes discovery of enabled services (APIs), software artifacts in registries, 
# and serverless functions which represent the "software" running in the cloud environment.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1518 (Software Discovery)..."
echo "Tactics: discovery"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Policies that might restrict service usage or discovery
run_gcloud org-policies describe constraints/serviceuser.services --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"DISCOVERY: SOFTWARE\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"ServiceUsage.ListServices\" OR protoPayload.methodName:\"Repositories.List\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1518 - Software Discovery"
echo "====================================================================="

# --- SETUP ---
REPO_NAME="ttp-sim-repo-$(date +%s)"
LOCATION="us-east1"
echo "[*] SETUP: Creating a temporary Artifact Registry repository: ${REPO_NAME}"

run_gcloud artifacts repositories create "${REPO_NAME}" \
    --repository-format=docker \
    --location="${LOCATION}" \
    --description="TTP Simulation Repository for Software Discovery" \
    --project "${PROJECT_ID}" --quiet || echo "Setup failed, continuing simulation..."

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Software Discovery..."

echo "1. Listing enabled services (APIs) in the project..."
run_gcloud services list --enabled --project "${PROJECT_ID}" --limit 10 --quiet

echo "2. Listing Artifact Registry repositories (Software Artifacts)..."
run_gcloud artifacts repositories list --project "${PROJECT_ID}" --location="${LOCATION}" --quiet

echo "3. Listing Cloud Functions (Serverless Software)..."
run_gcloud functions list --project "${PROJECT_ID}" --limit 5 --quiet || echo "Cloud Functions API might not be enabled."

echo "4. Listing run_gcloud components (Client-side Software)..."
run_gcloud components list --limit 10 --quiet

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for Repository creation and listing activity..."
run_gcloud logging read "protoPayload.serviceName:\"artifactregistry.googleapis.com\" AND \
    (protoPayload.methodName:\"google.devtools.artifactregistry.v1.ArtifactRegistry.CreateRepository\" OR \
     protoPayload.methodName:\"google.devtools.artifactregistry.v1.ArtifactRegistry.ListRepositories\") AND \
    resource.labels.project_id=\"${PROJECT_ID}\"" \
    --project "${PROJECT_ID}" --limit 5 \
    --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" --quiet

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary Artifact Registry repository..."
run_gcloud artifacts repositories delete "${REPO_NAME}" --location="${LOCATION}" --project "${PROJECT_ID}" --quiet || echo "Teardown failed or repository didn't exist."

echo ""
echo "[+] T1518 Simulation and Coverage mapping complete."
