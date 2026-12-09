#!/usr/bin/env bash
source "$(dirname "$0")/scripts/common.sh"

# Source configuration
if [ -f "config.env" ]; then
    source config.env
else
    echo "Warning: config.env not found. Using defaults."
    export PROJECT_DEFAULT="mitre-default"
    export PROJECT_SECURE="mitre-secure"
fi

# Colors for output
COLOR_RESET="\033[0m"
COLOR_RED="\033[31m"
COLOR_GREEN="\033[32m"
COLOR_YELLOW="\033[33m"

# Seatbelt/Permission Fix: Use a local directory for run_gcloud configuration
export CLOUDSDK_CONFIG="$(pwd)/.gcloud_config"

echo -e "${COLOR_YELLOW}========================================================${COLOR_RESET}"
echo -e "${COLOR_YELLOW}🧹 GCP MITRE ATT&CK - Cleanup Script${COLOR_RESET}"
echo -e "${COLOR_YELLOW}========================================================${COLOR_RESET}"

# Helper function to delete resource if it exists
delete_resource() {
    local cmd=$1
    local name=$2
    echo -n "Deleting $name... "
    if $cmd > /dev/null 2>&1; then
        echo -e "${COLOR_GREEN}Done${COLOR_RESET}"
    else
        echo -e "${COLOR_YELLOW}Already gone or error${COLOR_RESET}"
    fi
}

# Helper to clean up service account keys in GCP
cleanup_sa_keys() {
    local project=$1
    echo -n "Cleaning up SA keys in $project... "
    local project_num
    project_num=$(run_gcloud projects describe "$project" --format="get(projectNumber)" 2>/dev/null) || true
    if [ ! -z "$project_num" ]; then
        local sa_email="${project_num}-compute@developer.gserviceaccount.com"
        local keys
        keys=$(run_gcloud iam service-accounts keys list --iam-account="$sa_email" --project="$project" --managed-by=user --format="value(name)" 2>/dev/null) || true
        for key in $keys; do
            run_gcloud iam service-accounts keys delete "$key" --iam-account="$sa_email" --project="$project" --quiet > /dev/null 2>&1 \
                || echo -n "(could not delete key ${key}) "
        done
        echo -e "${COLOR_GREEN}Done${COLOR_RESET}"
    else
        echo -e "${COLOR_YELLOW}Project not found${COLOR_RESET}"
    fi
}

# 1. Cleanup PROJECT_DEFAULT
echo -e "\n[*] Cleaning up project: ${PROJECT_DEFAULT}"
run_gcloud config set project "$PROJECT_DEFAULT" > /dev/null 2>&1 || true

# Delete instances
delete_resource "run_gcloud compute instances delete instance-1 --zone=us-central1-a" "instance-1"

# Delete buckets
delete_resource "run_gsutil rm -r gs://${PROJECT_DEFAULT}-sensitive-ab16" "bucket ${PROJECT_DEFAULT}-sensitive-ab16"

# Delete Service Account Keys
cleanup_sa_keys "$PROJECT_DEFAULT"

# Reset metadata
echo -n "Resetting project metadata... "
if run_gcloud compute project-info remove-metadata --keys=enable-oslogin,ssh-keys > /dev/null 2>&1; then
    echo -e "${COLOR_GREEN}Done${COLOR_RESET}"
else
    echo -e "${COLOR_YELLOW}Skip/Error${COLOR_RESET}"
fi

# 2. Cleanup PROJECT_SECURE
echo -e "\n[*] Cleaning up project: ${PROJECT_SECURE}"
run_gcloud config set project "$PROJECT_SECURE" > /dev/null 2>&1 || true

# Delete instances
delete_resource "run_gcloud compute instances delete instance-1 --zone=us-central1-a" "instance-1 in ${PROJECT_SECURE}"

# Delete buckets
delete_resource "run_gsutil rm -r gs://${PROJECT_SECURE}-sensitive-ab16" "bucket ${PROJECT_SECURE}-sensitive-ab16"

# Delete Service Account Keys
cleanup_sa_keys "$PROJECT_SECURE"

# Reset metadata
echo -n "Resetting project metadata... "
if run_gcloud compute project-info remove-metadata --keys=enable-oslogin,ssh-keys > /dev/null 2>&1; then
    echo -e "${COLOR_GREEN}Done${COLOR_RESET}"
else
    echo -e "${COLOR_YELLOW}Skip/Error${COLOR_RESET}"
fi

# 3. Global Resources
echo -e "\n[*] Cleaning up Global Resources..."
# Global exfiltration bucket used in demo 3a
delete_resource "run_gsutil rm -r gs://exfiltrater-gcs" "exfiltration bucket"

# Delete VPC Perimeter
ORG_ID=$(run_gcloud organizations list --format='value(ID)' 2>/dev/null) || true
if [ ! -z "$ORG_ID" ]; then
    POLICY_ID=$(run_gcloud access-context-manager policies list --organization "$ORG_ID" --format="value(name)" 2>/dev/null) || true
    if [ ! -z "$POLICY_ID" ]; then
        delete_resource "run_gcloud access-context-manager perimeters delete MITRESecureDemo --policy=${POLICY_ID}" "VPC Perimeter MITRESecureDemo"
    fi
fi

# Remove Org Policies (Set in 1b, 2b, 4b)
echo -e "\n[*] Resetting Org Policies..."
POLICIES=(
    "iam.automaticIamGrantsForDefaultServiceAccounts"
    "iam.disableServiceAccountKeyCreation"
    "compute.requireOsLogin"
    "compute.vmExternalIpAccess"
    "gcp.resourceLocations"
    "compute.restrictCloudNATUsage"
)

for policy in "${POLICIES[@]}"; do
    echo -n "Resetting $policy... "
    if run_gcloud org-policies reset "$policy" --project="$PROJECT_SECURE" > /dev/null 2>&1; then
        echo -e "${COLOR_GREEN}Done${COLOR_RESET}"
    else
        echo -e "${COLOR_YELLOW}Skip/Error${COLOR_RESET}"
    fi
done

# Local files
echo -e "\n[*] Removing local artifacts..."
# Only files the demo scenarios write: service account keys and the
# org-policy specs created by 1b/2b/4b. Never a blanket *.json.
rm -f key.json key2.json
rm -f iam.*.json compute.*.json gcp.*.json scripts/iam.*.json scripts/compute.*.json scripts/gcp.*.json
rm -f persistence-ssh-metadata-config
rm -rf .ssh_keys .gcloud_config
rm -f ~/.ssh/persistence ~/.ssh/persistence.pub

echo -e "\n${COLOR_GREEN}Cleanup complete!${COLOR_RESET}"
echo -e "${COLOR_YELLOW}========================================================${COLOR_RESET}"
