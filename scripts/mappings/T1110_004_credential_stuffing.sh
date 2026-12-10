#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1110.004 - Credential Stuffing
# Tactics: credential-access
#
# Username/password pairs leaked elsewhere replayed against Google sign-in.
#
# What this script does NOT do: it does not attempt sign-ins. Password
# attacks target Google sign-in (Cloud Identity / Google Workspace), which
# no gcloud command exercises, and scripting failed sign-ins against real
# accounts would lock them out. Service account keys are not a substitute:
# activating a key is local to gcloud and leaves no audit log.
#
# What it does: checks the preventive control that keeps API access from
# bypassing sign-in (no user-managed service account keys), queries the
# mapped Security Command Center detector, and reads the sign-in failure
# audit log its custom detection counts. That log only exists in Cloud
# Logging if Workspace / Cloud Identity data sharing with Google Cloud is
# enabled.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"

echo "====================================================================="
echo "Coverage check for T1110.004 (Credential Stuffing) - no sign-in attempts are made"
echo "====================================================================="

echo "[*] Prevention: user-managed service account keys (which bypass 2-Step Verification)..."
run_gcloud org-policies describe iam.disableServiceAccountKeyCreation --effective --project="${PROJECT_ID}" \
    || echo "[!] No policy is set on the project, or it could not be read."
echo "[*] Prevention that cannot be checked from gcloud: 2-Step Verification enforcement and"
echo "    login challenges are Cloud Identity / Workspace admin settings."

echo "[*] Detection: Security Command Center..."
query_scc_findings

echo "[*] Telemetry: Cloud Identity / Workspace sign-in failures..."
query_technique_telemetry

echo "[+] T1110.004 coverage check complete."
