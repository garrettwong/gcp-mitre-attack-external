#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# bq is called directly (not via a run_ wrapper) throughout this script.
require_cmd bq "install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install"
# MITRE ATT&CK Mapping Script
# Technique: T1213.006 - Data from Information Repositories: Databases
# Tactics: collection
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may leverage databases to mine valuable information. These databases may be hosted on-premises or in the cloud (both in platform-as-a-service and software-as-a-service environments). 
# 
# This script maps Google Cloud controls, telemetry, and policies 
# to demonstrate coverage for this specific TTP.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1213.006 (Databases)..."
echo "Tactics: collection"
echo "====================================================================="

# 1. Prevention / Organization Policies (If Applicable)
echo "[*] Checking associated Organization Policies..."
# Disabling public IP for Cloud SQL might be a relevant org policy
run_gcloud org-policies describe constraints/sql.restrictPublicIp --project "${PROJECT_ID}" --quiet || echo "Policy sql.restrictPublicIp not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"EXFILTRATION: BIGQUERY EXFILTRATION\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND protoPayload.methodName=\"jobservice.jobcompleted\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1213.006 - Data from Information Repositories: Databases"
echo "====================================================================="

# --- SETUP ---
DATASET_NAME="ttp_sim_t1213_006_$(date +%s)"
TABLE_NAME="sensitive_data"

echo "[*] SETUP: Creating a BigQuery dataset and populating it with mock sensitive data..."
bq mk --location=us-east1 --dataset "${PROJECT_ID}:${DATASET_NAME}"

echo "[*] SETUP: Creating table..."
bq query --use_legacy_sql=false "CREATE TABLE \`${PROJECT_ID}.${DATASET_NAME}.${TABLE_NAME}\` (id INT64, sensitive_info STRING)"

echo "[*] SETUP: Inserting data..."
bq query --use_legacy_sql=false "INSERT INTO \`${PROJECT_ID}.${DATASET_NAME}.${TABLE_NAME}\` (id, sensitive_info) VALUES (1, 'CONFIDENTIAL-DATA-999')"

# --- EXECUTION ---
echo "[*] EXECUTION: Performing Database Query to extract information..."
echo "Running SELECT query on ${DATASET_NAME}.${TABLE_NAME}..."
bq query --use_legacy_sql=false "SELECT * FROM \`${PROJECT_ID}.${DATASET_NAME}.${TABLE_NAME}\`"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for Data Access logs to propagate..."
sleep 20
echo "Checking logs for recent SELECT queries against BigQuery..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Fdata_access\" AND resource.type=\"bigquery_resource\" AND protoPayload.methodName=\"jobservice.jobcompleted\" AND protoPayload.serviceData.jobCompletedEvent.job.jobConfiguration.query.statementType=\"SELECT\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.serviceData.jobCompletedEvent.job.jobConfiguration.query.statementType)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing BigQuery dataset and table..."
bq rm -r -f --location=us-east1 --dataset "${PROJECT_ID}:${DATASET_NAME}"

echo ""
echo "[+] T1213.006 Simulation and Coverage mapping complete."
