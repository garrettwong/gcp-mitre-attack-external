#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1546 - Event Triggered Execution
# Tactics: privilege-escalation, persistence
# Platform: Google Cloud Platform (GCP)

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
PROJECT_NUMBER=$(run_gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')

echo "====================================================================="
echo "Evaluating GCP Coverage for T1546 (Event Triggered Execution)..."
echo "Tactics: privilege-escalation, persistence"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy not found."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "[*] ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName:\"storage.buckets.update\" OR protoPayload.methodName:\"pubsub.topics.create\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1546 - Event Triggered Execution (GCS -> Pub/Sub)"
echo "====================================================================="

# --- SETUP ---
RANDOM_ID=$(LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom | head -c 6)
BUCKET_NAME="ttp-sim-t1546-bucket-${RANDOM_ID}"
TOPIC_NAME="ttp-sim-t1546-topic-${RANDOM_ID}"
SUBSCRIPTION_NAME="ttp-sim-t1546-sub-${RANDOM_ID}"

echo "[*] SETUP: Creating GCS Bucket, Pub/Sub Topic, and Subscription..."
# Using run_gsutil as fallback for run_gcloud storage if proxy issues persist
run_gsutil mb -p "${PROJECT_ID}" -l us-east1 "gs://${BUCKET_NAME}"
run_gcloud pubsub topics create "${TOPIC_NAME}" --project "${PROJECT_ID}"
run_gcloud pubsub subscriptions create "${SUBSCRIPTION_NAME}" --topic "${TOPIC_NAME}" --project "${PROJECT_ID}"

echo "[*] SETUP: Granting GCS permission to publish to the topic..."
# Use the known pattern for GCS service account
GCS_SERVICE_ACCOUNT="service-${PROJECT_NUMBER}@gs-project-accounts.iam.gserviceaccount.com"

# Try to grant permission, if it fails, try to fetch it first
if ! run_gcloud pubsub topics add-iam-policy-binding "${TOPIC_NAME}" \
    --member="serviceAccount:${GCS_SERVICE_ACCOUNT}" \
    --role="roles/pubsub.publisher" \
    --project "${PROJECT_ID}"; then
    
    echo "[*] Retrying with fetched service account..."
    GCS_SERVICE_ACCOUNT=$(run_gsutil kms serviceaccount -p "${PROJECT_ID}")
    run_gcloud pubsub topics add-iam-policy-binding "${TOPIC_NAME}" \
        --member="serviceAccount:${GCS_SERVICE_ACCOUNT}" \
        --role="roles/pubsub.publisher" \
        --project "${PROJECT_ID}"
fi

echo "[*] SETUP: Creating GCS notification trigger..."
run_gsutil notification create -f json -t "projects/${PROJECT_ID}/topics/${TOPIC_NAME}" "gs://${BUCKET_NAME}"

# --- EXECUTION ---
echo "[*] EXECUTION: Triggering event by uploading a file..."
echo "malicious-content" > "ttp_trigger.txt"
run_gsutil cp "ttp_trigger.txt" "gs://${BUCKET_NAME}/ttp_trigger.txt"

# --- VALIDATION ---
echo "[*] VALIDATION: Checking if event-triggered execution (notification) occurred..."
echo "Waiting 15 seconds for notification to propagate..."
sleep 15

echo "Pulling message from Pub/Sub subscription..."
PULL_RESULT=$(run_gcloud pubsub subscriptions pull "${SUBSCRIPTION_NAME}" --auto-ack --limit=1 --format="json" --project "${PROJECT_ID}") || true

if [[ -n "$PULL_RESULT" && "$PULL_RESULT" != "[]" ]]; then
    echo "[+] SUCCESS: Received event notification in Pub/Sub!"
    # Pretty-print with jq when available; fall back to raw JSON so a
    # missing jq (cosmetic here) never aborts the script under `set -e`.
    echo "$PULL_RESULT" | jq . 2>/dev/null || echo "$PULL_RESULT"
else
    echo "[-] FAILURE: No notification received in Pub/Sub."
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gsutil rm -r "gs://${BUCKET_NAME}"
run_gcloud pubsub subscriptions delete "${SUBSCRIPTION_NAME}" --project "${PROJECT_ID}"
run_gcloud pubsub topics delete "${TOPIC_NAME}" --project "${PROJECT_ID}"
rm "ttp_trigger.txt"

echo ""
echo "[+] T1546 Simulation and Coverage mapping complete."
