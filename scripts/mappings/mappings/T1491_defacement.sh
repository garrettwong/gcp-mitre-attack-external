#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1491 - Defacement
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may modify visual content available internally or externally to an enterprise network, 
# thus affecting the integrity of the original content. 
# Internal defacement involves modifying content that is intended for internal users, 
# such as an internal corporate intranet or portal.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1491 (Defacement)..."
echo "Tactics: impact"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Public access prevention is a key control for preventing unauthorized external exposure,
# though T1491 covers internal as well.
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
# Defacement involves object creation/overwrite which is an Admin Activity or Data Access.
run_gcloud logging read "resource.type=\"gcs_bucket\" AND protoPayload.methodName:\"storage.objects.create\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1491 - Internal Defacement"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary bucket and initial internal portal content..."
BUCKET_NAME="ttp-sim-t1491-$(date +%s)"
INDEX_FILE="portal.html"
echo "<html><body><h1>Internal Corporate Portal</h1><p>Confidential Internal Information.</p></body></html>" > "${INDEX_FILE}"

if run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location=us-east1 --quiet; then
    echo "Uploading original internal content to gs://${BUCKET_NAME}/${INDEX_FILE}..."
    run_gcloud storage cp "${INDEX_FILE}" "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet
    CREATED_RESOURCES=true
else
    echo "[!] Failed to create bucket, simulation may fail."
    CREATED_RESOURCES=false
fi

# --- EXECUTION ---
if [ "$CREATED_RESOURCES" = true ]; then
    echo "[*] EXECUTION: Performing Internal Defacement (Simulation)..."
    
    echo "Creating defaced internal content..."
    DEFACED_FILE="defaced_internal.html"
    echo "<html><body><h1 style='color:orange;'>INTERNAL SYSTEMS COMPROMISED</h1><p>Contact IT immediately.</p></body></html>" > "${DEFACED_FILE}"

    echo "Overwriting internal portal content with defaced content..."
    # Overwriting the portal.html with defaced content
    run_gcloud storage cp "${DEFACED_FILE}" "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet
    
    echo "Current content of gs://${BUCKET_NAME}/${INDEX_FILE}:"
    run_gcloud storage cat "gs://${BUCKET_NAME}/${INDEX_FILE}"
else
    echo "[!] Skipping execution as setup failed."
fi

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying telemetry..."
echo "Waiting 20 seconds for logs to propagate..."
sleep 20
echo "Checking logs for object creation/overwrite activity in the simulation bucket..."
run_gcloud logging read "resource.labels.bucket_name=\"${BUCKET_NAME}\" AND protoPayload.methodName:\"storage.objects.create\"" \
    --project "${PROJECT_ID}" --limit 10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_RESOURCES" = true ]; then
    run_gcloud storage rm "gs://${BUCKET_NAME}/${INDEX_FILE}" --quiet 2>/dev/null
    run_gcloud storage buckets delete "gs://${BUCKET_NAME}" --quiet 2>/dev/null
fi
rm -f "${INDEX_FILE}" "${DEFACED_FILE}"

echo ""
echo "[+] T1491 Simulation and Coverage mapping complete."
