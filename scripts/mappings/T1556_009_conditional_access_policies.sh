#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1556.009 - Conditional Access Policies
# Tactics: defense-impairment, persistence, credential-access
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# Adversaries may disable or modify conditional access policies to enable persistent access to compromised accounts. 
# Conditional access policies are additional verifications used by identity providers.
# In GCP, this is typically implemented via Context-Aware Access (CAA) and Access Context Manager (ACM).
#
# This script maps Google Cloud controls, telemetry, and policies 
# to demonstrate coverage for this specific TTP.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure-500915}"


echo "====================================================================="
echo "Evaluating GCP Coverage for T1556.009 (Conditional Access Policies)..."
echo "Tactics: defense-impairment, persistence, credential-access"
echo "====================================================================="

# 1. Prevention / Organization Policies
echo "[*] Checking associated Organization Policies..."
run_gcloud org-policies describe constraints/compute.disableSerialPortAccess --project "${PROJECT_ID}" || echo "Policy not found or error."

# 2. Detection / Security Command Center (SCC)
if [ -n "${ORG_ID}" ]; then
  echo "[*] Querying Security Command Center for related findings..."
  query_scc_findings
else
  echo "ORG_ID not set, skipping SCC query."
fi

# 3. Telemetry / Cloud Audit Logs
echo "[*] Simulating Cloud Logging query for telemetry..."
run_gcloud logging read "logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.serviceName:\"accesscontextmanager.googleapis.com\" OR protoPayload.methodName:\"SetIamPolicy\")" --limit=5 --project "${PROJECT_ID}"

echo ""
echo "====================================================================="
echo "ACTIVE SIMULATION: T1556.009 - Conditional Access Policy Modification"
echo "====================================================================="

if [ -z "${ORG_ID}" ]; then
    echo "[!] ORG_ID not set. Simulating via IAM Policy with Conditions instead of Access Context Manager."
    
    # --- SETUP ---
    echo "[*] SETUP: Creating a temporary service account..."
    TIMESTAMP=$(date +%s)
    SA_NAME="ttp-conditional-sa-${TIMESTAMP}"
    SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

    run_gcloud iam service-accounts create "${SA_NAME}" \
        --display-name="TTP Conditional Access SA" \
        --project "${PROJECT_ID}" || { echo "Failed to create service account. Exiting."; exit 1; }

    echo "Waiting for service account to propagate..."
    sim_sleep 10

    # --- EXECUTION ---
    echo "[*] EXECUTION: Adding an IAM binding with a condition (Simulating a Conditional Access Policy)..."
    CONDITION_TITLE="TemporaryAccess"
    CONDITION_EXPR="request.time < timestamp(\"$(date -u -v+1d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "+1 day" +%Y-%m-%dT%H:%M:%SZ)\")"
    
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/browser" \
        --condition="expression=${CONDITION_EXPR},title=${CONDITION_TITLE},description=Testing" \
        --project "${PROJECT_ID}" --quiet || { echo "Failed to add conditional IAM binding. Exiting."; exit 1; }

    echo "[*] EXECUTION: Modifying the IAM binding to remove the condition (Simulating bypassing the policy)..."
    # To "modify" it in a way that represents defense impairment, we remove the condition but keep the access.
    run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/browser" \
        --condition="expression=${CONDITION_EXPR},title=${CONDITION_TITLE},description=Testing" \
        --project "${PROJECT_ID}"
    
    # We use a custom role or browser role here as well to avoid basic role restriction
    run_gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${SA_EMAIL}" \
        --role="roles/browser" \
        --project "${PROJECT_ID}" --quiet || { echo "Failed to remove condition. Exiting."; exit 1; }

    echo "Waiting for policy to propagate (10s)..."
    sim_sleep 10

    # --- VALIDATION ---
    echo "[*] VALIDATION: Verifying the condition was removed..."
    # Check if the member has the role WITHOUT a condition.
    POLICY=$(run_gcloud projects get-iam-policy "${PROJECT_ID}" --format="json") || true
    
    # Use jq if available for better parsing
    if command -v jq &> /dev/null; then
        HAS_CONDITION=$(echo "${POLICY}" | jq -r ".bindings[] | select(.members[] | contains(\"${SA_EMAIL}\")) | .condition // empty") || true
        if [ -z "${HAS_CONDITION}" ] && echo "${POLICY}" | grep -q "${SA_EMAIL}"; then
             echo "[+] SUCCESS: Conditional Access Policy modification (condition removal) verified."
        else
             echo "[-] FAILURE: Policy state not as expected. Condition found: ${HAS_CONDITION}"
        fi
    else
        # Fallback to grep with more care
        if echo "${POLICY}" | grep -q "${SA_EMAIL}" && ! echo "${POLICY}" | grep -C 5 "${SA_EMAIL}" | grep -q "condition"; then
            echo "[+] SUCCESS: Conditional Access Policy modification (condition removal) verified."
        else
            echo "[-] FAILURE: Policy state not as expected (condition might still exist or binding missing)."
        fi
    fi

    echo "Waiting for logs to propagate (20s)..."
    sim_sleep 20
    echo "Checking Cloud Audit Logs for SetIamPolicy events..."
    run_gcloud logging read "protoPayload.methodName:\"SetIamPolicy\" AND protoPayload.resourceName:\"projects/${PROJECT_ID}\"" \
        --project "${PROJECT_ID}" --limit 5 --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)"

    # --- TEARDOWN ---
    echo "[*] TEARDOWN: Cleaning up..."
    # Remove whatever role the SA ended up with (could be roles/browser or roles/viewer if it auto-switched)
    # We'll just remove both to be safe or list them first.
    CURRENT_ROLES=$(echo "${POLICY}" | jq -r ".bindings[] | select(.members[] | contains(\"${SA_EMAIL}\")) | .role" 2>/dev/null || echo "roles/browser")
    for ROLE in ${CURRENT_ROLES}; do
        run_gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
            --member="serviceAccount:${SA_EMAIL}" \
            --role="${ROLE}" \
            --project "${PROJECT_ID}"
    done
    run_gcloud iam service-accounts delete "${SA_EMAIL}" --project "${PROJECT_ID}"

else
    echo "[*] ORG_ID detected. Simulating via Access Context Manager (ACM) access levels..."
    POLICY_NAME=$(run_gcloud access-context-manager policies list --organization="${ORG_ID}" --format="value(name)" --limit=1) || true
    if [ -z "${POLICY_NAME}" ]; then
        echo "[-] No Access Context Manager policy found for organization ${ORG_ID} (or no permission to list it)." >&2
        exit 1
    fi
    POLICY_ID="${POLICY_NAME##*/}"
    echo "[*] ACM Policy found: ${POLICY_NAME}"

    LEVEL="ttp_t1556_009_$(date +%s)"
    STRICT_SPEC="$(mktemp)"
    OPEN_SPEC="$(mktemp)"
    cleanup_acm() {
        run_gcloud access-context-manager levels delete "${LEVEL}" --policy="${POLICY_ID}" --quiet || true
        rm -f "${STRICT_SPEC}" "${OPEN_SPEC}"
    }
    trap cleanup_acm EXIT

    # --- SETUP: a conditional access level that only trusts the corporate range ---
    printf -- '- ipSubnetworks:\n  - 203.0.113.0/24\n' > "${STRICT_SPEC}"
    run_gcloud access-context-manager levels create "${LEVEL}" --policy="${POLICY_ID}" \
        --title="TTP T1556.009 corporate network" --basic-level-spec="${STRICT_SPEC}"

    # --- EXECUTION: weaken the condition so every source IP satisfies it ---
    echo "[*] EXECUTION: Widening access level ${LEVEL} to 0.0.0.0/0 (conditional access bypass)..."
    printf -- '- ipSubnetworks:\n  - 0.0.0.0/0\n' > "${OPEN_SPEC}"
    run_gcloud access-context-manager levels update "${LEVEL}" --policy="${POLICY_ID}" \
        --basic-level-spec="${OPEN_SPEC}"

    # --- VALIDATION ---
    sim_sleep 20
    EVENTS=$(run_gcloud logging read \
        "protoPayload.methodName=\"google.identity.accesscontextmanager.v1.AccessContextManager.UpdateAccessLevel\"" \
        --organization="${ORG_ID}" --limit=5 --format="value(protoPayload.methodName)") || true
    if echo "${EVENTS}" | grep -q "UpdateAccessLevel"; then
        echo "[+] SUCCESS: access level modification captured in Admin Activity audit logs."
    else
        echo "[!] UpdateAccessLevel not yet visible in audit logs (propagation can take minutes)."
    fi
fi

echo ""
echo "[+] T1556.009 Simulation and Coverage mapping complete."
