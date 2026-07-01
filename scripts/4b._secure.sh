#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number ${PROJECT_ID})
run_gcloud config set project $PROJECT_ID

run_gcloud services enable compute.googleapis.com \
    --project ${PROJECT_ID}

cat >compute.vmExternalIpAccess.json <<EOF
{
  "name": "projects/${PROJECT_NUMBER}/policies/compute.vmExternalIpAccess",
  "spec": { n
    "rules": [
      {mm     +++0v e
        "denyAll": true
      }
    ]
  }
}
EOF
run_gcloud org-policies set-policy compute.vmExternalIpAccess.json
run_gcloud org-policies describe compute.vmExternalIpAccess --project ${PROJECT_ID} --format=json



cat >gcp.resourceLocations.json <<EOF
{
  "name": "projects/${PROJECT_NUMBER}/policies/gcp.resourceLocations",
  "spec": {
    "rules": [
      {
        "values": {
          "allowedValues": [
            "in:us-east1-locations",
            "in:us-west1-locations"
          ]
        }
      }
    ]
  }
}
EOF
run_gcloud org-policies set-policy gcp.resourceLocations.json
run_gcloud org-policies describe gcp.resourceLocations --project ${PROJECT_ID} --format=json



cat > compute.restrictCloudNATUsage.json <<EOF
{
  "name": "projects/${PROJECT_NUMBER}/policies/compute.restrictCloudNATUsage",
  "spec": {
    "rules": [
      {
        "values": {
          "allowedValues": [
            "projects/${PROJECT_ID}/regions/us-central1/subnetworks/default",
            "projects/${PROJECT_ID}/regions/us-east4/subnetworks/default"
          ]
        }
      }
    ]
  }
}
EOF

run_gcloud org-policies set-policy compute.restrictCloudNATUsage.json
run_gcloud org-policies describe compute.restrictCloudNATUsage --project ${PROJECT_ID} --format=json
