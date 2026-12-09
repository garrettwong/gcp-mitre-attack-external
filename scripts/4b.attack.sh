#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# Scenario 4b (secure project) — T1578.002 Create Cloud Instance and
# T1535 Unused/Unsupported Cloud Regions against the org policies set by
# 4b._secure.sh (resource locations, external IPs, Cloud NAT).
export MITRE_TECHNIQUE="T1578.002"

# Scenario 1b proved no service account key exists to steal; the steps
# below assume an insider credential.
expect_blocked "authenticate with a service account key" \
    run_gcloud auth activate-service-account --key-file key2.json

# this fails due to constraints/gcp.resourceLocations (only allows: us-west1 and us-east1)
expect_blocked "create VM in us-central1 (constraints/gcp.resourceLocations)" \
run_gcloud beta compute \
    --project="${PROJECT_ID}" instances create instance-4 \
    --zone=us-central1-a --machine-type=e2-medium \
    --subnet=default --maintenance-policy=MIGRATE \
    --service-account="${PROJECT_NUMBER}"-compute@developer.gserviceaccount.com \
    --scopes=https://www.googleapis.com/auth/devstorage.read_only,https://www.googleapis.com/auth/logging.write,https://www.googleapis.com/auth/monitoring.write,https://www.googleapis.com/auth/servicecontrol,https://www.googleapis.com/auth/service.management.readonly,https://www.googleapis.com/auth/trace.append \
    --image-family=debian-10 \
    --image-project=debian-cloud --boot-disk-size=10GB \
    --boot-disk-type=pd-balanced --boot-disk-device-name=instance-4 \
    --no-shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring --reservation-affinity=any

# this fails due to constraints/compute.vmExternalIpAccess (only allows: --no-address)
expect_blocked "create VM with an external IP (constraints/compute.vmExternalIpAccess)" \
run_gcloud beta compute \
    --project="${PROJECT_ID}" instances create instance-4 \
    --zone=us-west1-a --machine-type=e2-medium \
    --subnet=default --maintenance-policy=MIGRATE \
    --service-account="${PROJECT_NUMBER}"-compute@developer.gserviceaccount.com \
    --scopes=https://www.googleapis.com/auth/devstorage.read_only,https://www.googleapis.com/auth/logging.write,https://www.googleapis.com/auth/monitoring.write,https://www.googleapis.com/auth/servicecontrol,https://www.googleapis.com/auth/service.management.readonly,https://www.googleapis.com/auth/trace.append \
    --image-family=debian-10 \
    --image-project=debian-cloud --boot-disk-size=10GB \
    --boot-disk-type=pd-balanced --boot-disk-device-name=instance-4 \
    --no-shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring --reservation-affinity=any

# this is allowed, but then we realize we don't have internet access
expect_allowed "create VM in us-west1 without an external IP" \
run_gcloud beta compute \
    --project="${PROJECT_ID}" instances create instance-4 \
    --zone=us-west1-a --machine-type=e2-medium \
    --subnet=default --maintenance-policy=MIGRATE \
    --service-account="${PROJECT_NUMBER}"-compute@developer.gserviceaccount.com \
    --scopes=https://www.googleapis.com/auth/devstorage.read_only,https://www.googleapis.com/auth/logging.write,https://www.googleapis.com/auth/monitoring.write,https://www.googleapis.com/auth/servicecontrol,https://www.googleapis.com/auth/service.management.readonly,https://www.googleapis.com/auth/trace.append \
    --image-family=debian-10 \
    --image-project=debian-cloud --boot-disk-size=10GB \
    --boot-disk-type=pd-balanced --boot-disk-device-name=instance-4 \
    --no-shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring --reservation-affinity=any \
    --metadata=startup-script=apt-get\ update$'\n'apt-get\ install\ -y\ apache2\ telnet \
    --no-address

# VM UP, but no internet??? let's create a nat
expect_allowed "create Cloud Router in us-west1" \
run_gcloud compute routers create crx-usw1 --network=default \
    --region us-west1 \
    --advertisement-mode=default --asn=64512 --description "Create to allow internet access for Cloud NAT"

# blocked by constraints/compute.restrictCloudNATUsage (NAT creation only allowed in us-central1 and us-east4 default subnets)
expect_blocked "create Cloud NAT in us-west1 (constraints/compute.restrictCloudNATUsage)" \
run_gcloud compute routers nats create natx-usw1 \
    --router=crx-usw1 \
    --region us-west1 \
    --auto-allocate-nat-external-ips \
    --nat-all-subnet-ip-ranges

finish_controls
