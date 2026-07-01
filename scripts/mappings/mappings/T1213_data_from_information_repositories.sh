#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1213 - Data from Information Repositories
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may leverage information repositories to mine valuable information. Information repositories are tools that allow for storage of information, typically to facilitate collaboration or information sharing between users. In GCP, this includes services like Artifact Registry, Cloud Source Repositories, and BigQuery.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1213 (Data from Information Repositories)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Example: Restricting public access to repositories or forcing signed images
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"COLLECTION: DATA DISCOVERY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Query for listing repositories in Artifact Registry
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"google.devtools.artifactregistry.v1.ArtifactRegistry.ListRepositories\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1213 - Data from Information Repositories"
echo "====================================================================="

# --- SETUP ---
REPO_NAME="ttp-sim-repo-$(date +%s)"
LOCATION="us-east1"
echo "[*] SETUP: Creating a temporary Artifact Registry repository: ${REPO_NAME}"

run_gcloud artifacts repositories create "${REPO_NAME}" \
    --repository-format=docker \
    --location="${LOCATION}" \
    --description="TTP Simulation Repository for T1213" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Information Repository Discovery and Data Harvesting..."

echo "[*] Listing all Artifact Registry repositories in the project..."
run_gcloud artifacts repositories list --project "${PROJECT_ID}" --location="${LOCATION}"

echo "[*] Describing the specific repository to gather metadata..."
run_gcloud artifacts repositories describe "${REPO_NAME}" --location="${LOCATION}" --project "${PROJECT_ID}"

echo "[*] (Simulated) Attempting to list packages in the repository..."
run_gcloud artifacts packages list --repository="${REPO_NAME}" --location="${LOCATION}" --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for recent Artifact Registry discovery events..."
run_gcloud logging read "protoPayload.methodName=(\"google.devtools.artifactregistry.v1.ArtifactRegistry.ListRepositories\" OR \"google.devtools.artifactregistry.v1.ArtifactRegistry.GetRepository\" OR \"google.devtools.artifactregistry.v1.ArtifactRegistry.CreateRepository\" OR \"google.devtools.artifactregistry.v1.ArtifactRegistry.DeleteRepository\")" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary Artifact Registry repository..."
run_gcloud artifacts repositories delete "${REPO_NAME}" --location="${LOCATION}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1213 Simulation and Coverage mapping complete."
