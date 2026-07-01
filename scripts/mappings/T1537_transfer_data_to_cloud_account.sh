#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1537 - Transfer Data to Cloud Account
# Tactics: exfiltration
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may exfiltrate data by transferring the data, including through 
# sharing/syncing and creating backups of cloud environments, to another 
# cloud account they control on the same service.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1537 (Transfer Data to Cloud Account)..."
echo "Tactics: exfiltration"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Domain Restricted Sharing is a key prevention for sharing resources with external accounts
echo "Checking for Domain Restricted Sharing policy..."
run_gcloud org-policies describe constraints/iam.allowedPolicyMemberDomains --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.allowedPolicyMemberDomains not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"EXFILTRATION: CLOUD STORAGE\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Look for cross-project or cross-bucket copies
run_gcloud logging read "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.objects.copy\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1537 - Transfer Data to Cloud Account"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating source and destination (attacker) buckets..."
SOURCE_BUCKET="ttp-sim-t1537-src-$(date +%s)"
DEST_BUCKET="ttp-sim-t1537-dest-$(date +%s)"
TEMP_FILE="sensitive_report.pdf"

echo "Creating dummy sensitive data..."
echo "CONFIDENTIAL DATA - DO NOT EXFILTRATE" > "${TEMP_FILE}"

if run_gcloud storage buckets create "gs://${SOURCE_BUCKET}" --project "${PROJECT_ID}" --location=us-east1 --quiet && \
   run_gcloud storage buckets create "gs://${DEST_BUCKET}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    echo "Uploading sensitive data to source bucket..."
    run_gcloud storage cp "${TEMP_FILE}" "gs://${SOURCE_BUCKET}/${TEMP_FILE}" --quiet
    CREATED_RESOURCES=true
else
    echo "[!] Failed to create buckets, simulation may fail."
    CREATED_RESOURCES=false
fi

# --- EXECUTION ---
if [ "$CREATED_RESOURCES" = true ]; then
    echo "[*] EXECUTION: Transferring data to 'attacker' cloud bucket..."
    
    # Simulating the exfiltration by copying from source to destination
    # In a real T1537, the destination would be in a different project.
    echo "Copying data from gs://${SOURCE_BUCKET} to gs://${DEST_BUCKET}..."
    run_gcloud storage cp "gs://${SOURCE_BUCKET}/${TEMP_FILE}" "gs://${DEST_BUCKET}/${TEMP_FILE}" --quiet
    
    echo "[+] Data transfer complete."
else
    echo "[!] Skipping execution as setup failed."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30

echo "Checking for bucket creation or storage activity..."
run_gcloud logging read "(resource.type=\"gcs_bucket\" OR resource.type=\"gcs_bucket\") AND (protoPayload.methodName:\"storage.buckets.create\" OR protoPayload.methodName:\"storage.objects.copy\") AND (protoPayload.resourceName:\"${SOURCE_BUCKET}\" OR protoPayload.resourceName:\"${DEST_BUCKET}\")" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_RESOURCES" = true ]; then
    run_gcloud storage rm "gs://${SOURCE_BUCKET}/${TEMP_FILE}" --quiet
    run_gcloud storage rm "gs://${DEST_BUCKET}/${TEMP_FILE}" --quiet
    run_gcloud storage buckets delete "gs://${SOURCE_BUCKET}" --quiet
    run_gcloud storage buckets delete "gs://${DEST_BUCKET}" --quiet
fi
rm -f "${TEMP_FILE}"

echo ""
echo "[+] T1537 Simulation and Coverage mapping complete."
