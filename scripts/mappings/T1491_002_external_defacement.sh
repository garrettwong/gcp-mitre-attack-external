#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1491.002 - External Defacement
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# An adversary may deface systems external to an organization in an attempt to deliver messaging, 
# intimidate, or otherwise mislead an organization or users. External defacement involves modifying 
# the content of an external-facing system, such as a web server or storage bucket serving static content.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1491.002 (External Defacement)..."
echo "Tactics: impact"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
echo "Checking for Public Access Prevention on GCS..."
run_gcloud org-policies describe constraints/storage.publicAccessPrevention --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/storage.publicAccessPrevention not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"IMPACT: DEFACEMENT\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
# Defacement involves object creation/overwrite which is an Admin Activity or Data Access (if enabled).
run_gcloud logging read "resource.type=\"gcs_bucket\" AND protoPayload.methodName:\"storage.objects.create\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1491.002 - External Defacement"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary bucket and initial website content..."
BUCKET_NAME="ttp-sim-t1491-002-$(date +%s)"
INDEX_FILE="index.html"
echo "<html><body><h1>Welcome to our Corporate Website</h1><p>This is legitimate content.</p></body></html>" > "${INDEX_FILE}"

if run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    echo "Uploading original content to gs://${BUCKET_NAME}/${INDEX_FILE}..."
    run_gcloud storage cp "${INDEX_FILE}" "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet
    CREATED_RESOURCES=true
else
    echo "[!] Failed to create bucket, simulation may fail."
    CREATED_RESOURCES=false
fi

# --- EXECUTION ---
if [ "$CREATED_RESOURCES" = true ]; then
    echo "[*] EXECUTION: Performing External Defacement (Simulation)..."
    
    echo "Creating defaced content..."
    DEFACED_FILE="defaced.html"
    echo "<html><body><h1 style='color:red;'>HACKED BY MITRE ATT&CK SIMULATION</h1><p>Your site has been defaced for testing purposes.</p></body></html>" > "${DEFACED_FILE}"

    echo "Overwriting legitimate content with defaced content..."
    # Overwriting the index.html with defaced content
    run_gcloud storage cp "${DEFACED_FILE}" "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet
    
    echo "Current content of gs://${BUCKET_NAME}/${INDEX_FILE}:"
    run_gsutil cat "gs://${BUCKET_NAME}/${INDEX_FILE}"
else
    echo "[!] Skipping execution as setup failed."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 30 seconds for logs to propagate..."
sleep 30
echo "Checking logs for object creation/overwrite activity..."
run_gcloud logging read "resource.labels.bucket_name=\"${BUCKET_NAME}\" AND protoPayload.methodName:\"storage.objects.create\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_RESOURCES" = true ]; then
    run_gcloud storage rm "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet
    run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --quiet
fi
rm -f "${INDEX_FILE}" "${DEFACED_FILE}"

echo ""
echo "[+] T1491.002 Simulation and Coverage mapping complete."
