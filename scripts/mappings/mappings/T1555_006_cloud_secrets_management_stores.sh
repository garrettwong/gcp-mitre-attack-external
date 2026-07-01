#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1555.006 - Cloud Secrets Management Stores
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may acquire credentials from cloud-native secret management solutions 
# such as Google Cloud Secret Manager.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1555.006 (Cloud Secrets Management Stores)..."
echo "Tactics: credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# There aren't many direct "Secret Manager" org policies, but iam.disableServiceAccountKeyCreation is relevant to credentials.
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/iam.disableServiceAccountKeyCreation not found."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"CREDENTIAL_ACCESS: SECRET_MANAGER\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "protoPayload.serviceName=\"secretmanager.googleapis.com\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1555.006 - Cloud Secrets Management Stores"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Ensuring Secret Manager API is enabled..."
run_gcloud services enable secretmanager.googleapis.com --project "${PROJECT_ID}"

echo "[*] SETUP: Creating a temporary secret..."
SECRET_NAME="ttp-sim-t1555-006-$(date +%s)"
SECRET_VALUE="MYSUPERSECRETVALUE"

if run_gcloud secrets create "${SECRET_NAME}" --replication-policy="user-managed" --locations="us-east1" --project "${PROJECT_ID}"; then
    echo "Adding a version to the secret..."
    echo -n "${SECRET_VALUE}" | run_gcloud secrets versions add "${SECRET_NAME}" --data-file=- --project "${PROJECT_ID}"
    CREATED_RESOURCES=true
else
    echo "[!] Failed to create secret, simulation may fail."
    CREATED_RESOURCES=false
fi

# --- EXECUTION ---
if [ "$CREATED_RESOURCES" = true ]; then
    echo "[*] EXECUTION: Accessing Secret Manager (Simulation)..."
    
    echo "Listing secrets in the project..."
    run_gcloud secrets list --project "${PROJECT_ID}" --limit=10

    echo "Describing the secret metadata..."
    run_gcloud secrets describe "${SECRET_NAME}" --project "${PROJECT_ID}"

    echo "Accessing the secret value (Credential Access)..."
    run_gcloud secrets versions access 1 --secret="${SECRET_NAME}" --project "${PROJECT_ID}"
    
else
    echo "[!] Skipping execution as setup failed."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Note: Secret Manager Data Access logs must be enabled for 'AccessSecretVersion' to show up."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for recent Secret Manager activity..."
run_gcloud logging read "resource.type=\"secretmanager_secret\" AND protoPayload.serviceName=\"secretmanager.googleapis.com\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_RESOURCES" = true ]; then
    run_gcloud secrets delete "${SECRET_NAME}" --project "${PROJECT_ID}" --quiet
fi

echo ""
echo "[+] T1555.006 Simulation and Coverage mapping complete."
