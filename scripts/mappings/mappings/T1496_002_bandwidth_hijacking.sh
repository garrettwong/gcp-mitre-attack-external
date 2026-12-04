#!/usr/bin/env bash
# Source common utilities if they exist
COMMON_SCRIPT="$(dirname "$0")/../common.sh"
if [ -f "${COMMON_SCRIPT}" ]; then
    source "${COMMON_SCRIPT}"
fi

# MITRE ATT&CK Mapping Script
# Technique: T1496.002 - Bandwidth Hijacking
# Tactics: impact
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may leverage the network bandwidth resources of co-opted systems to complete resource-intensive tasks, 
# which may impact system and/or hosted service availability. 
# This script simulates T1496.002 by creating a VM and running a bandwidth-intensive process (uploading large files to GCS).

# Project configuration
PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
ZONE="us-east1-b"
INSTANCE_NAME="ttp-sim-t1496-002-$(date +%s)"
BUCKET_NAME="ttp-sim-t1496-002-$(date +%s)"
NETWORK="mitre-net-1782778551"
SUBNET="mitre-net-1782778551-subnet"

# Function fallback if common.sh is not available

echo "====================================================================="
echo "Evaluating GCP Coverage for T1496.002 (Bandwidth Hijacking)..."
echo "Tactics: impact"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableInstanceAccessControlByEmail --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"RESOURCE_USAGE: BANDWIDTH_HIJACKING\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1496.002 - Bandwidth Hijacking"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Creating a temporary GCS bucket..."
run_gcloud storage buckets create "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" --location="us-east1"

# Identify the default compute service account
SA_EMAIL=$(run_gcloud iam service-accounts list --project "${PROJECT_ID}" --filter="displayName:Compute Engine default service account" --format="value(email)")
echo "[*] SETUP: Granting storage permissions to service account: ${SA_EMAIL}"
run_gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" --member="serviceAccount:${SA_EMAIL}" --role="roles/storage.objectAdmin" --project "${PROJECT_ID}" --quiet

# Create a temporary startup script file
# Use mktemp so concurrent runs cannot clobber each other's script.
STARTUP_SCRIPT=$(mktemp /tmp/startup_script_t1496_002.XXXXXXXX.sh)
cat <<EOF > "${STARTUP_SCRIPT}"
#! /bin/bash
# Generate a 50MB file
dd if=/dev/zero of=/tmp/largefile bs=1M count=50
# Loop to upload the file and consume bandwidth
for i in {1..5}; do
    run_gsutil cp /tmp/largefile gs://${BUCKET_NAME}/largefile_\$i
done
EOF

echo "[*] SETUP: Creating a temporary Compute Instance with startup script..."
run_gcloud compute instances create "${INSTANCE_NAME}" \
    --zone="${ZONE}" \
    --machine-type="e2-micro" \
    --project "${PROJECT_ID}" \
    --network="${NETWORK}" \
    --subnet="${SUBNET}" \
    --scopes="https://www.googleapis.com/auth/cloud-platform" \
    --shielded-secure-boot \
    --metadata-from-file="startup-script=${STARTUP_SCRIPT}" \
    --no-address --quiet || { echo "Failed to create instance. Exiting."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Bandwidth hijacking simulation is running via startup script..."
# (No extra action needed as it runs on boot)

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying simulation intent and telemetry..."
echo "Waiting 90 seconds for instance to start and run script..."
sleep 90

echo "Checking if files were uploaded to the bucket..."
if run_gcloud storage ls "gs://${BUCKET_NAME}" --project "${PROJECT_ID}" | grep -q "largefile_"; then
    echo "[+] SUCCESS: Bandwidth hijacking simulation (file uploads) was detected in GCS."
else
    echo "[-] FAILURE: No files found in the bucket. Simulation may have failed or is still running."
fi

echo "Checking logs for storage activity..."
run_gcloud logging read "protoPayload.methodName=\"storage.objects.create\" AND resource.labels.bucket_name=\"${BUCKET_NAME}\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.resourceName)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Removing temporary instance, bucket and files..."
run_gcloud compute instances delete "${INSTANCE_NAME}" --zone="${ZONE}" --project "${PROJECT_ID}"
run_gcloud storage rm --recursive "gs://${BUCKET_NAME}" --project "${PROJECT_ID}"
rm -f "${STARTUP_SCRIPT}"

echo ""
echo "[+] T1496.002 Simulation and Coverage mapping complete."
