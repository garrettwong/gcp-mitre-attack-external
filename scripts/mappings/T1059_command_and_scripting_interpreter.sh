#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Active Simulation Script
# Technique: T1059 - Command and Scripting Interpreter (simulated via sub-technique T1059.004 Unix Shell)
# Tactics: execution
# 
# Description:
# Adversaries may abuse Unix shell interpreters to execute commands, scripts, or binaries. 
# These interfaces provide ways of interacting with computer systems and are a common 
# feature in many environments. In GCP, adversaries often use Bash scripts to automate 
# discovery, persistence, or exfiltration tasks.
#
# This script simulates an adversary running a Bash script to perform automated 
# reconnaissance of GCP infrastructure (Instances and Networks).

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
DISCOVERY_SCRIPT="gcp_recon_simulation.sh"

echo "====================================================================="
echo "Active Simulation for T1059.004 (Unix Shell - Bash Scripting)..."
echo "Tactics: execution"
echo "====================================================================="

# Setup cleanup trap
cleanup() {
    echo "[*] Phase 3: Teardown - Removing temporary discovery script..."
    rm -f "${DISCOVERY_SCRIPT}"
}
trap cleanup EXIT

# 0. Infrastructure Setup
echo "[*] Phase 0: Setup - Preparing the discovery script..."
cat <<EOF > "${DISCOVERY_SCRIPT}"
#!/usr/bin/env bash
# Source common.sh (absolute path, expanded when this file is written) so
# the child inherits run_gcloud and the simulation settings.
source "${PROJECT_ROOT}/scripts/common.sh"
echo "--- Starting Automated GCP Reconnaissance ---"
echo "Listing Compute Instances..."
run_gcloud compute instances list --project="${PROJECT_ID}" --limit=5
echo "Listing VPC Networks..."
run_gcloud compute networks list --project="${PROJECT_ID}" --limit=5
echo "--- Reconnaissance Complete ---"
EOF
chmod +x "${DISCOVERY_SCRIPT}"

# 1. Execution (The Attack Simulation)
echo "[*] Phase 1: Execution - Running the malicious bash script..."
# We execute the script directly, which is the core of T1059.004
./"${DISCOVERY_SCRIPT}"

# Give logs a few seconds to propagate
echo "[*] Waiting for telemetry to propagate (15s)..."
if [ "$SIMULATE_GCP" != "true" ]; then
    sim_sleep 15
fi

# 2. Validation / Telemetry
echo "[*] Phase 2: Validation - Checking Cloud Audit Logs for discovery actions..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
# These are the API calls the script made. Shell execution inside a VM is not
# in Cloud Audit Logs; it needs guest telemetry (Ops Agent auditd) or an EDR.
LOG_QUERY="logName=\"projects/${PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity\" AND (protoPayload.methodName=\"v1.compute.instances.list\" OR protoPayload.methodName=\"v1.compute.networks.list\")"

echo "[*] Querying Cloud Logging for reconnaissance activity..."
# Use the helper to run run_gcloud
run_gcloud logging read "${LOG_QUERY}" --project="${PROJECT_ID}" --limit=2

echo "[+] Active simulation execution and validation complete."
