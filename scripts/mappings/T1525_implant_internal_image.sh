#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1525 - Implant Internal Image
# Tactics: persistence
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may implant cloud or container images with malicious code to establish persistence 
# after gaining access to an environment. In GCP, this can be achieved by creating a custom 
# compute image that may contain backdoors or malicious startup scripts.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="${ZONE:-us-east1-b}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1525 (Implant Internal Image)..."
echo "Tactics: persistence"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
# Note: There isn't a direct "disable image creation" policy, but trusted image projects can be restricted.
run_gcloud org-policies describe constraints/compute.trustedImageProjects --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/compute.trustedImageProjects not set."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND mute=\"UNMUTED\" AND category=\"PERSISTENCE: IMAGE ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.images.insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1525 - Implant Internal Image"
echo "====================================================================="

# --- SETUP ---
DISK_NAME="ttp-sim-t1525-disk-$(date +%s)"
IMAGE_NAME="ttp-sim-t1525-image-$(date +%s)"

echo "[*] SETUP: Creating a temporary disk to use as an image source..."
run_gcloud compute disks create "${DISK_NAME}" \
    --size=10GB \
    --zone="${ZONE}" \
    --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a custom image from the disk (Simulating Implanted Image)..."
run_gcloud compute images create "${IMAGE_NAME}" \
    --source-disk="${DISK_NAME}" \
    --source-disk-zone="${ZONE}" \
    --storage-location="us-east1" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying the image exists and checking telemetry..."
MAX_RETRIES=3
RETRY_COUNT=0
SUCCESS=false

while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    sleep 5
    if run_gcloud compute images list --project "${PROJECT_ID}" --filter="name:${IMAGE_NAME}" --format="value(name)" | grep -q "${IMAGE_NAME}"; then
        echo "[+] SUCCESS: Image ${IMAGE_NAME} was created and verified."
        SUCCESS=true
        break
    fi
    RETRY_COUNT=$((RETRY_COUNT+1))
    echo "[*] Validation retry $RETRY_COUNT/$MAX_RETRIES..."
done

if [ "$SUCCESS" = false ]; then
    echo "[-] FAILURE: Image ${IMAGE_NAME} was not found in listing after $MAX_RETRIES retries."
fi

echo "Waiting 15 seconds for logs to propagate..."
sleep 15
echo "Checking logs for images.insert events..."
run_gcloud logging read "protoPayload.methodName=\"v1.compute.images.insert\" AND protoPayload.resourceName:\"images/${IMAGE_NAME}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary image and disk..."
run_gcloud compute images delete "${IMAGE_NAME}" --project "${PROJECT_ID}" --quiet
run_gcloud compute disks delete "${DISK_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet

echo ""
echo "[+] T1525 Simulation and Coverage mapping complete."
