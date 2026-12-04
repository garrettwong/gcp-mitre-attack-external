#!/usr/bin/env bash

# MITRE ATT&CK Mapping Script
# Technique: T1199 - Trusted Relationship
# Tactics: initial-access
# Platform: Google Cloud Platform (GCP)

# Description:
# Adversaries may breach or otherwise leverage organizations who have access to intended victims. 
# Access through trusted third party relationship abuses an existing connection that may not be 
# protected. In GCP, this can be simulated by leveraging a service account that has 
# cross-project or cross-organization permissions, or by creating a service account key 
# that represents a "trusted" credential from a third party.

# Fallback for run_gcloud if common.sh is missing

# Determine Project ID and Original Account
PROJECT_ID=$(run_gcloud config get-value project 2>/dev/null) || true
if [ -z "${PROJECT_ID}" ]; then
    PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
fi
ORIGINAL_ACCOUNT=$(run_gcloud auth list --filter="status:ACTIVE" --format="value(account)" | head -n 1)

echo "====================================================================="
echo "Active Simulation for T1199 (Trusted Relationship)"
echo "Project: ${PROJECT_ID}"
echo "User: ${ORIGINAL_ACCOUNT}"
echo "====================================================================="

# --- SETUP ---
# We simulate a "trusted" third-party service account being created or leveraged.
SA_NAME="trusted-partner-sa-$(date +%s)"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
KEY_FILE=$(mktemp /tmp/t1199_trusted_key.XXXXXXXX.json)

echo "[*] SETUP: Creating a 'trusted' partner service account: ${SA_EMAIL}"
run_gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="Trusted Third Party Partner" \
    --project "${PROJECT_ID}"

echo "[*] Waiting for service account to exist..."
for i in {1..10}; do
    if run_gcloud iam service-accounts describe "${SA_EMAIL}" --project="${PROJECT_ID}" &>/dev/null; then
        echo " [+] Service account exists."
        SA_EXISTS=true
        break
    fi
    echo -n "."
    sleep 5
done
echo ""

if [ "${SA_EXISTS}" != true ]; then
    echo "[!] Service account ${SA_EMAIL} still not visible. Proceeding anyway but expect failures."
fi

echo "[*] SETUP: Checking and potentially disabling iam.disableServiceAccountKeyCreation policy..."
POLICY_STATUS=$(run_gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project="${PROJECT_ID}" --format="value(spec.rules[0].enforce)" 2>/dev/null) || true
# Initialized here: only set to true inside the block below, but read again
# during teardown — without this, `set -u` would abort when the policy
# was never enforced in the first place.
RE_ENABLE_POLICY=false

if [ "${POLICY_STATUS}" == "True" ]; then
    echo "[!] Organization policy 'constraints/iam.disableServiceAccountKeyCreation' is ENFORCED."
    echo "[*] Attempting to temporarily disable it for simulation..."
    # Create a temporary policy file to disable enforcement
    # Use mktemp so concurrent runs cannot clobber each other's policy file.
    BYPASS_POLICY=$(mktemp /tmp/bypass_policy.XXXXXXXX.yaml)
    cat <<EOF > "${BYPASS_POLICY}"
name: projects/${PROJECT_ID}/policies/iam.disableServiceAccountKeyCreation
spec:
  rules:
  - enforce: false
EOF
    run_gcloud org-policies set-policy "${BYPASS_POLICY}" --project="${PROJECT_ID}"
    RE_ENABLE_POLICY=true

    echo "[*] Waiting for policy propagation (this can take up to 60s)..."
    for i in {1..12}; do
        echo -n "."
        sleep 5
        # Try to create a dummy key to check if policy has propagated
        # Use mktemp so concurrent runs cannot clobber each other's probe key.
        PROBE_KEY=$(mktemp /tmp/probe_key.XXXXXXXX.json)
        if run_gcloud iam service-accounts keys create "${PROBE_KEY}" --iam-account="${SA_EMAIL}" --project="${PROJECT_ID}" --quiet 2>/dev/null; then
            echo " Success!"
            rm -f "${PROBE_KEY}"
            POLICY_PROPAGATED=true
            break
        fi
    done
    echo ""
fi

echo "[*] SETUP: Creating a key for the trusted service account (simulating credential theft/leak)..."
if [ ! -f "${KEY_FILE}" ]; then
    run_gcloud iam service-accounts keys create "${KEY_FILE}" \
        --iam-account="${SA_EMAIL}" \
        --project "${PROJECT_ID}"
fi

echo "[*] SETUP: Granting roles/viewer and roles/iam.serviceAccountViewer to the service account..."
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/viewer" --quiet > /dev/null
run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/iam.serviceAccountViewer" --quiet > /dev/null

echo "[*] Waiting for IAM propagation (30s)..."
sleep 30

# --- EXECUTION ---
echo "[*] EXECUTION: Leveraging the 'trusted' relationship to access resources..."

# Simulate the adversary using the stolen "trusted" key
echo "[>] Authenticating as the trusted service account (with retries for propagation)..."
AUTH_SUCCESS=false
for i in {1..10}; do
    if run_gcloud auth activate-service-account "${SA_EMAIL}" --key-file="${KEY_FILE}" --quiet 2>/dev/null; then
        echo " [+] Authentication successful!"
        AUTH_SUCCESS=true
        break
    fi
    echo -n "."
    sleep 5
done
echo ""

if [ "${AUTH_SUCCESS}" == false ]; then
    echo "[!] FAILED to authenticate as the trusted service account after multiple attempts."
    echo "[*] Continuing with existing credentials for telemetry simulation..."
fi
echo "[>] Performing actions as the trusted identity: listing storage buckets..."
run_gcloud storage buckets list --project "${PROJECT_ID}" --limit=5

# Simulate discovery of other identities
echo "[>] Performing discovery: listing service accounts..."
run_gcloud iam service-accounts list --project "${PROJECT_ID}" --limit=5

# --- VALIDATION ---
echo "[*] VALIDATION: Reverting to original account to check telemetry..."
if [ -n "${ORIGINAL_ACCOUNT}" ]; then
    run_gcloud config set account "${ORIGINAL_ACCOUNT}" --quiet
fi

echo "[*] Checking for telemetry of 'Trusted Relationship' abuse..."
echo "[*] Waiting 30 seconds for logs to propagate..."
sleep 30

# Look for Service Account Key creation and usage
echo "[*] Querying Cloud Audit Logs for key creation and usage..."
run_gcloud logging read "protoPayload.methodName:(\"google.iam.admin.v1.CreateServiceAccountKey\" OR \"google.storage.buckets.list\") AND protoPayload.authenticationInfo.principalEmail:\"${SA_EMAIL}\"" \
    --project "${PROJECT_ID}" --limit=10 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" || echo "No logs found yet."

# Check for SCC findings related to IAM anomalies if ORG_ID is set
if [ -n "${ORG_ID}" ]; then
    echo "[*] Checking SCC for related findings..."
    run_gcloud scc findings list "${ORG_ID}" --location=global \
      --filter="category:\"PERSISTENCE: IAM ANOMALY\" OR category:\"INITIAL_ACCESS: TRUSTED_RELATIONSHIP\"" \
      --limit=5
fi

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up..."

# Revert to original account (redundant but safe)
if [ -n "${ORIGINAL_ACCOUNT}" ]; then
    run_gcloud config set account "${ORIGINAL_ACCOUNT}" --quiet
fi

echo "[*] Removing temporary service account and key..."
run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"
rm -f "${KEY_FILE}"

if [ "${RE_ENABLE_POLICY}" == true ]; then
    echo "[*] TEARDOWN: Re-enabling iam.disableServiceAccountKeyCreation policy..."
    # Use mktemp so concurrent runs cannot clobber each other's policy file.
    RESTORE_POLICY=$(mktemp /tmp/restore_policy.XXXXXXXX.yaml)
    cat <<EOF > "${RESTORE_POLICY}"
name: projects/${PROJECT_ID}/policies/iam.disableServiceAccountKeyCreation
spec:
  rules:
  - enforce: true
EOF
    run_gcloud org-policies set-policy "${RESTORE_POLICY}" --project="${PROJECT_ID}"
    [ -n "${BYPASS_POLICY:-}" ] && rm -f "${BYPASS_POLICY}"
    rm -f "${RESTORE_POLICY}"
fi

echo "====================================================================="
echo "[+] Simulation complete for T1199."
echo "====================================================================="
