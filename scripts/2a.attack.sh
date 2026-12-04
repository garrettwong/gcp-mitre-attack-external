#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"

# ssh-keygen is called directly below (host-side key generation).
require_cmd ssh-keygen

PROJECT_ID="${PROJECT_DEFAULT:-mitre-default}"
PROJECT_NUMBER=$(get_project_number "${PROJECT_ID}")
run_gcloud config set project "$PROJECT_ID"

# authenticate
run_gcloud auth activate-service-account --key-file key.json

# Use local directory for SSH keys to avoid Seatbelt issues
mkdir -p .ssh_keys
SSH_KEY_PATH=".ssh_keys/persistence"

# do ssh keys
#ssh-keygen -t rsa -f $SSH_KEY_PATH -C persistence-user -q -N ""
#chmod 400 $SSH_KEY_PATH
#SSH_PUB_KEY=$(cat ${SSH_KEY_PATH}.pub)
rm -f "$SSH_KEY_PATH" "${SSH_KEY_PATH}.pub"

# Generate the key quietly without prompting
ssh-keygen -t rsa -f "$SSH_KEY_PATH" -C "persistence-user" -q -N ""

chmod 400 "$SSH_KEY_PATH"
SSH_PUB_KEY=$(cat "${SSH_KEY_PATH}.pub")

cat > persistence-ssh-metadata-config << EOF
persistence-user:$SSH_PUB_KEY
EOF

run_gcloud compute project-info add-metadata \
    --metadata="enable-oslogin=FALSE"

run_gcloud compute project-info add-metadata \
    --metadata-from-file ssh-keys=persistence-ssh-metadata-config

FIRST_IP=$(run_gcloud compute instances list \
    --format="value(networkInterfaces[0].accessConfigs[0].natIP)" | head -1)

VM_NAME=$(run_gcloud compute instances list \
    --format="value(name)" | head -1)

run_gcloud compute ssh persistence-user@"${VM_NAME}" \
    --zone us-central1-a -- -vvvv

ssh -vvvv -i "$SSH_KEY_PATH" -l persistence-user "${FIRST_IP}"
