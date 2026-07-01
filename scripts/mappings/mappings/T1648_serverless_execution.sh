#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1648 - Serverless Execution
# Tactics: execution
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may abuse serverless computing, integration, and automation services 
# to execute arbitrary code in cloud environments. 

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
REGION="us-east1"
FUNCTION_NAME="ttp-sim-t1648-$(date +%s)"
TEMP_DIR="temp_t1648"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1648 (Serverless Execution)..."
echo "Tactics: execution"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# For serverless, common policies might restrict allowed ingress or VPC SC
run_gcloud org-policies describe constraints/cloudfunctions.allowedIngressSettings --project ${PROJECT_ID} || echo "Policy cloudfunctions.allowedIngressSettings not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXECUTION: SERVERLESS\"" \
    --limit=5 || echo "No serverless findings found or ORG_ID access issues."
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.serviceName=\"cloudfunctions.googleapis.com\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1648 - Serverless Execution"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Enabling necessary APIs..."
run_gcloud services enable cloudfunctions.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com run.googleapis.com logging.googleapis.com --project "${PROJECT_ID}"

echo "[*] SETUP: Granting permissions to service accounts..."
PROJECT_NUMBER=$(run_gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")
for SA in "${PROJECT_NUMBER}-compute@developer.gserviceaccount.com" "${PROJECT_NUMBER}@cloudbuild.gserviceaccount.com"; do
  for ROLE in "roles/storage.admin" "roles/logging.logWriter" "roles/artifactregistry.admin"; do
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA}" \
        --role="${ROLE}" \
        --condition=None --quiet
  done
done

echo "[*] SETUP: Creating temporary function files..."
mkdir -p "${TEMP_DIR}"
cat <<EOF > "${TEMP_DIR}/main.py"
def hello_http(request):
    """Simple HTTP Cloud Function"""
    print("T1648 Simulation Executed!")
    return 'T1648 Simulation Executed!'
EOF

# No requirements.txt to minimize build complexity

echo "[*] SETUP: Deploying Cloud Function: ${FUNCTION_NAME}"
run_gcloud functions deploy "${FUNCTION_NAME}" \
    --runtime python310 \
    --trigger-http \
    --ingress-settings=internal-and-gclb \
    --no-allow-unauthenticated \
    --region "${REGION}" \
    --project "${PROJECT_ID}" \
    --source "./${TEMP_DIR}" \
    --entry-point hello_http \
    --no-gen2 \
    --quiet || { echo "Failed to deploy function. Exiting."; rm -rf "${TEMP_DIR}"; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Triggering the Cloud Function..."
# Use run_gcloud functions call as it works even with internal-only/gclb-only ingress settings
run_gcloud functions call "${FUNCTION_NAME}" --region "${REGION}" --project "${PROJECT_ID}"


# --- VALIDATION ---
echo "[*] VALIDATION: Verifying execution logs..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

# Check for invocation logs
run_gcloud logging read "resource.type=\"cloud_function\" AND resource.labels.function_name=\"${FUNCTION_NAME}\" AND textPayload:\"T1648 Simulation Executed!\"" \
    --project "${PROJECT_ID}" --limit 5

# Check for Audit Log of the call (if available)
run_gcloud logging read "protoPayload.serviceName=\"cloudfunctions.googleapis.com\" AND protoPayload.resourceName:\"${FUNCTION_NAME}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Deleting the temporary Cloud Function and local files..."
run_gcloud functions delete "${FUNCTION_NAME}" --region "${REGION}" --project "${PROJECT_ID}" --quiet
rm -rf "${TEMP_DIR}"

echo "[*] TEARDOWN: Removing temporary IAM bindings..."
for SA in "${PROJECT_NUMBER}-compute@developer.gserviceaccount.com" "${PROJECT_NUMBER}@cloudbuild.gserviceaccount.com"; do
  for ROLE in "roles/storage.admin" "roles/logging.logWriter" "roles/artifactregistry.admin"; do
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA}" \
        --role="${ROLE}" \
        --condition=None --quiet
  done
done


echo ""
echo "[+] T1648 Simulation and Coverage mapping complete."
