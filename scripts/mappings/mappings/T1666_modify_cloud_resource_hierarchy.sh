#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1666 - Modify Cloud Resource Hierarchy
# Tactics: defense-impairment
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may attempt to modify hierarchical structures in infrastructure-as-a-service (IaaS) 
# environments in order to evade defenses. IaaS environments often group resources into a hierarchy, 
# such as an organization, folder, and project structure. By modifying these structures, 
# adversaries may be able to gain unauthorized access to resources, bypass security controls, 
# or hide their activities.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ORG_ID=$(run_gcloud organizations list --format="value(ID)" --limit=1)

echo "====================================================================="
echo "Evaluating GCP Coverage for T1666 (Modify Cloud Resource Hierarchy)..."
echo "Tactics: defense-impairment"
echo "Project ID: ${PROJECT_ID}"
echo "Org ID:     ${ORG_ID}"
echo "====================================================================="

if [ -z "${ORG_ID}" ]; then
  echo "Error: ORG_ID could not be determined. Folder operations require Org-level access."
  exit 1
fi

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Policy that restricts which domains can be added to IAM policies, often managed at the Org level.
run_gcloud org-policies describe constraints/iam.allowedPolicyMemberDomains --organization="${ORG_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
run_gcloud scc findings list "${ORG_ID}" --location=global \
  --filter="state=\"ACTIVE\" AND (category=\"PERSISTENCE: IAM ANOMALY\" OR category=\"DEFENSE_EVASION: RESOURCE_HIERARCHY_MODIFICATION\")" \
  --limit=5

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Search for folder creation or movement in the organization's activity logs
run_gcloud logging read "logName=\"organizations/${ORG_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"Folders.CreateFolder\" OR protoPayload.methodName:\"Folders.MoveFolder\")" --limit=5

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1666 - Modify Cloud Resource Hierarchy"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating temporary folders..."
ROOT_FOLDER_NAME="ttp-root-$(date +%s)"
TARGET_FOLDER_NAME="ttp-target-$(date +%s)"
SUB_FOLDER_NAME="ttp-sub-$(date +%s)"

ROOT_FOLDER_ID=$(run_gcloud resource-manager folders create --display-name="${ROOT_FOLDER_NAME}" --organization="${ORG_ID}" --format="value(name)" | cut -d'/' -f2) || true
TARGET_FOLDER_ID=$(run_gcloud resource-manager folders create --display-name="${TARGET_FOLDER_NAME}" --organization="${ORG_ID}" --format="value(name)" | cut -d'/' -f2) || true

if [ -z "${ROOT_FOLDER_ID}" ] || [ -z "${TARGET_FOLDER_ID}" ]; then
  echo "[-] FAILURE: Failed to create initial folders. Exiting."
  exit 1
fi
echo "[+] Created Root Folder: ${ROOT_FOLDER_NAME} (${ROOT_FOLDER_ID})"
echo "[+] Created Target Folder: ${TARGET_FOLDER_NAME} (${TARGET_FOLDER_ID})"

SUB_FOLDER_ID=$(run_gcloud resource-manager folders create --display-name="${SUB_FOLDER_NAME}" --folder="${ROOT_FOLDER_ID}" --format="value(name)" | cut -d'/' -f2) || true
if [ -z "${SUB_FOLDER_ID}" ]; then
  echo "[-] FAILURE: Failed to create sub-folder. Exiting."
  exit 1
fi
echo "[+] Created Sub-folder: ${SUB_FOLDER_NAME} (${SUB_FOLDER_ID}) under Root Folder"

# --- EXECUTION ---
echo "[*] EXECUTION: Moving sub-folder from Root Folder to Target Folder..."
run_gcloud resource-manager folders move "${SUB_FOLDER_ID}" --folder="${TARGET_FOLDER_ID}" || { echo "Failed to move folder. Exiting."; exit 1; }

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying folder hierarchy change..."
CURRENT_PARENT=$(run_gcloud resource-manager folders describe "${SUB_FOLDER_ID}" --format="value(parent)") || true
if [[ "${CURRENT_PARENT}" == "folders/${TARGET_FOLDER_ID}" ]]; then
    echo "[+] SUCCESS: Sub-folder ${SUB_FOLDER_ID} was successfully moved to Target Folder ${TARGET_FOLDER_ID}."
else
    echo "[-] FAILURE: Sub-folder ${SUB_FOLDER_ID} parent is ${CURRENT_PARENT}, expected folders/${TARGET_FOLDER_ID}."
fi

echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking organization logs for Folders.MoveFolder activity..."
run_gcloud logging read "logName=\"organizations/${ORG_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName:\"Folders.MoveFolder\" AND protoPayload.resourceName:\"folders/${SUB_FOLDER_ID}\"" \
    --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary folders..."
# Note: Folders must be empty to be deleted, but we've moved the sub-folder.
# Actually, delete the sub-folder first, then the root and target.
run_gcloud resource-manager folders delete "${SUB_FOLDER_ID}"
run_gcloud resource-manager folders delete "${ROOT_FOLDER_ID}"
run_gcloud resource-manager folders delete "${TARGET_FOLDER_ID}"

echo ""
echo "[+] T1666 Simulation and Coverage mapping complete."
