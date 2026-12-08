#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

cat >iam.automaticIamGrantsForDefaultServiceAccounts.json <<EOF
{
  "name": "projects/${PROJECT_NUMBER}/policies/iam.automaticIamGrantsForDefaultServiceAccounts",
  "spec": {
    "rules": [
      {
        "enforce": true
      }
    ]
  }
}
EOF
run_gcloud org-policies set-policy iam.automaticIamGrantsForDefaultServiceAccounts.json
run_gcloud org-policies describe iam.automaticIamGrantsForDefaultServiceAccounts --project "${PROJECT_ID}" --format=json



cat >iam.disableServiceAccountKeyCreation.json <<EOF
{
  "name": "projects/${PROJECT_NUMBER}/policies/iam.disableServiceAccountKeyCreation",
  "spec": {
    "rules": [
      {
        "enforce": true
      }
    ]
  }
}
EOF
run_gcloud org-policies set-policy iam.disableServiceAccountKeyCreation.json
run_gcloud org-policies describe iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" --format=json



run_gcloud services enable compute.googleapis.com orgpolicy.googleapis.com \
    --project "${PROJECT_ID}"


# Enable Service Account Key Creation Org POLICY
# SERVICE_ACCOUNT_EMAIL="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
# run_gcloud iam service-accounts keys create key2.json --iam-account $SERVICE_ACCOUNT_EMAIL