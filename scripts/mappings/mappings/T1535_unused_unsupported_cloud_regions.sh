#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1535 - Unused/Unsupported Cloud Regions
# Tactics: stealth
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may create cloud instances in unused geographic service regions in order to evade detection. 
# Access is usually obtained through compromising accounts used to manage cloud infrastructure.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1535 (Unused/Unsupported Cloud Regions)..."
echo "Tactics: stealth"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
echo "Checking for Resource Location Restriction policy..."
# constraints/gcp.resourceLocations is the policy that restricts where resources can be created.
run_gcloud org-policies describe constraints/gcp.resourceLocations --project ${PROJECT_ID} 2>/dev/null || echo "Policy constraints/gcp.resourceLocations not enforced or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"STEALTH: UNUSED REGION\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND protoPayload.methodName=\"v1.compute.instances.insert\"" --limit=5 --project ${PROJECT_ID}

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1535 - Unused/Unsupported Cloud Regions"
echo "====================================================================="

# --- SETUP ---
# Choose a region that is allowed by policy but potentially 'unused' or different from primary.
# Based on org policy, us-east1 and us-west1 are allowed.
SIM_REGION="us-west1"
SIM_ZONE="us-west1-a"
NETWORK_NAME="mitre-net-1782778551"
SUBNET_NAME="ttp-sim-t1535-subnet-$(date +%s)"
INSTANCE_NAME="ttp-sim-t1535-$(date +%s)"

echo "[*] SETUP: Preparing to create instance in ${SIM_REGION}..."

# Create a temporary subnet in the target region if it doesn't exist
echo "[*] SETUP: Creating temporary subnet ${SUBNET_NAME} in ${SIM_REGION}..."
if run_gcloud compute networks subnets create "${SUBNET_NAME}" \
    --project "${PROJECT_ID}" \
    --network "${NETWORK_NAME}" \
    --region "${SIM_REGION}" \
    --range "10.153.5.0/24" \
    --quiet; then
    echo "[+] Subnet ${SUBNET_NAME} created."
    CREATED_SUBNET=true
else
    echo "[!] Failed to create subnet. It might already exist or there's an error."
    CREATED_SUBNET=false
fi

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a VM instance in an unusual region (${SIM_REGION})..."
if [ "$CREATED_SUBNET" = true ]; then
    if run_gcloud compute instances create "${INSTANCE_NAME}" \
        --project "${PROJECT_ID}" \
        --zone "${SIM_ZONE}" \
        --machine-type="e2-micro" \
        --subnet "${SUBNET_NAME}" \
        --maintenance-policy=TERMINATE \
        --provisioning-model=SPOT \
        --shielded-secure-boot \
        --no-address \
        --quiet; then
        echo "[+] Instance ${INSTANCE_NAME} created successfully in ${SIM_REGION}."
        CREATED_INSTANCE=true
    else
        echo "[!] Failed to create instance."
        CREATED_INSTANCE=false
    fi
else
    echo "[!] Skipping instance creation as subnet setup failed."
    CREATED_INSTANCE=false
fi

# --- VALIDATION ---
if [ "$CREATED_INSTANCE" = true ]; then
    echo "[*] VALIDATION: Verifying the instance exists in the target region..."
    run_gcloud compute instances list --project "${PROJECT_ID}" --filter="name=${INSTANCE_NAME}" --zones="${SIM_ZONE}"
    
    echo "[*] VALIDATION: Checking Audit Logs for the creation event..."
    echo "Waiting 30 seconds for logs to propagate..."
    sleep 30
    run_gcloud logging read "resource.type=\"gce_instance\" AND protoPayload.methodName=\"v1.compute.instances.insert\" AND resource.labels.zone=\"${SIM_ZONE}\"" \
        --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.authenticationInfo.principalEmail, protoPayload.methodName)"
else
    echo "[!] Skipping validation as setup/execution failed."
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up temporary resources..."
if [ "$CREATED_INSTANCE" = true ]; then
    run_gcloud compute instances delete "${INSTANCE_NAME}" --project "${PROJECT_ID}" --zone "${SIM_ZONE}" --quiet
fi

if [ "$CREATED_SUBNET" = true ]; then
    run_gcloud compute networks subnets delete "${SUBNET_NAME}" --project "${PROJECT_ID}" --region "${SIM_REGION}" --quiet
fi

echo ""
echo "[+] T1535 Simulation and Coverage mapping complete."
