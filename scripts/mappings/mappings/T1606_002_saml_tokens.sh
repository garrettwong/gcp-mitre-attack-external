#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1606.002 - SAML Tokens
# Tactics: credential-access
# Platform: Google Cloud Platform (GCP)
#
# Description:
# Adversaries may forge SAML tokens with any permissions claims and lifetimes if they possess a valid SAML token-signing certificate.
# This simulation demonstrates the configuration of a Workload Identity Pool with a SAML provider using a self-signed certificate,
# mimicking how an adversary might configure a malicious identity provider to gain access to GCP.

PROJECT_ID="${PROJECT_SECURE:-$(run_gcloud config get-value project)}"
POOL_ID="ttp-saml-pool-$(date +%s)"
PROVIDER_ID="ttp-saml-provider"

if [ -z "${PROJECT_ID}" ]; then
  echo "Error: PROJECT_ID or PROJECT_SECURE is not set and could not be determined."
  exit 1
fi

echo "====================================================================="
echo "Evaluating GCP Coverage for T1606.002 (SAML Tokens)..."
echo "Tactics: credential-access"
echo "Project ID: ${PROJECT_ID}"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/iam.disableWorkloadIdentityPoolCreation --project "${PROJECT_ID}" 2>/dev/null || echo "Policy constraints/iam.disableWorkloadIdentityPoolCreation not found."

# 2. Detection / Security Command Center (SCC)
echo "[*] Querying Security Command Center for related findings..."
if [ -n "${ORG_ID}" ]; then
  run_gcloud scc findings list "${ORG_ID}" --location=global \
    --filter="state=\"ACTIVE\" AND category=\"PERSISTENCE: IAM ANOMALY\"" \
    --limit=5
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry (Identity Pool Activity)..."
run_gcloud logging read "protoPayload.methodName:\"google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPool\" OR protoPayload.methodName:\"google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider\"" \
    --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1606.002 - SAML Tokens (Workload Identity Provider)"
echo "====================================================================="

# --- SETUP ---
echo "[*] SETUP: Generating a self-signed certificate for the SAML IdP..."
openssl req -x509 -newkey rsa:2048 -keyout saml.key -out saml.crt -days 1 -nodes -subj "/CN=malicious-idp" 2>/dev/null
CERT_DATA=$(cat saml.crt | grep -v "BEGIN CERTIFICATE" | grep -v "END CERTIFICATE" | tr -d '\n\r')

echo "[*] SETUP: Creating a temporary Workload Identity Pool..."
run_gcloud iam workload-identity-pools create "${POOL_ID}" \
    --location="global" \
    --display-name="TTP Simulation Pool" \
    --project "${PROJECT_ID}" || { echo "Failed to create pool. Skipping execution."; exit 1; }

# --- EXECUTION ---
echo "[*] EXECUTION: Creating a SAML Provider (simulating a malicious IdP configuration)..."
cat << XML > saml-metadata.xml
<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor entityID="https://malicious-idp.example.com" xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>${CERT_DATA}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://malicious-idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
XML

run_gcloud iam workload-identity-pools providers create-saml "${PROVIDER_ID}" \
    --workload-identity-pool="${POOL_ID}" \
    --location="global" \
    --display-name="Malicious SAML Provider" \
    --idp-metadata-path="saml-metadata.xml" \
    --attribute-mapping="google.subject=assertion.subject" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: Verifying SAML provider existence..."
if run_gcloud iam workload-identity-pools providers describe "${PROVIDER_ID}" --workload-identity-pool="${POOL_ID}" --location="global" --project "${PROJECT_ID}" &> /dev/null; then
    echo "[+] SUCCESS: SAML Provider ${PROVIDER_ID} was successfully created."
else
    echo "[-] FAILURE: SAML Provider ${PROVIDER_ID} was not found."
fi

echo "Waiting 10 seconds for logs..."
sleep 10
run_gcloud logging read "protoPayload.methodName:\"CreateWorkloadIdentityPoolProvider\" AND protoPayload.resourceName:\"projects/${PROJECT_ID}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}\"" \
    --project "${PROJECT_ID}" --limit 1 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

# --- TEARDOWN ---
echo "[*] TEARDOWN: Cleaning up resources..."
run_gcloud iam workload-identity-pools providers delete "${PROVIDER_ID}" --workload-identity-pool="${POOL_ID}" --location="global" --project "${PROJECT_ID}" --quiet
run_gcloud iam workload-identity-pools delete "${POOL_ID}" --location="global" --project "${PROJECT_ID}" --quiet
rm saml-metadata.xml saml.key saml.crt

echo ""
echo "[+] T1606.002 Simulation and Coverage mapping complete."
