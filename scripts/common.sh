#!/usr/bin/env bash

# common.sh - Shared logic for GCP MITRE ATT&CK scripts
#
# Fail fast: an unexpected command failure, an unset variable, or a
# failed pipeline stage aborts the script instead of letting later
# commands run against a half-configured project. Commands that
# legitimately tolerate failure use `cmd || true` (with a comment
# explaining why) or an explicit `if` test.
set -euo pipefail

# 1. Environment Setup
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PROJECT_ROOT

# Ambient variables read (but not always set) across the repo. Default
# them here so `set -u` doesn't trip scripts that only read them —
# ORG_ID is optional and normally comes from config.env.
export ORG_ID="${ORG_ID:-}"

# 2. Configuration
if [ -f "${PROJECT_ROOT}/config.env" ]; then
    # shellcheck source=/dev/null
    source "${PROJECT_ROOT}/config.env"
else
    # Default fallback values for demo purposes
    export PROJECT_DEFAULT="${PROJECT_DEFAULT:-mitre-default}"
    export PROJECT_SECURE="${PROJECT_SECURE:-mitre-secure}"
fi

# 3. Simulation Mode Detection
if [ "${FORCE_SIMULATE:-}" = "true" ] || [ "${SIMULATE_GCP:-}" = "true" ]; then
    export SIMULATE_GCP=true
else
    export SIMULATE_GCP=false
fi

# Audit log written by simulation mode. Overridable so tests (and
# parallel runs) can write to an isolated location.
export AUDIT_LOG_FILE="${AUDIT_LOG_FILE:-${PROJECT_ROOT}/logs/audit_logs.json}"

# MITRE technique attributed to the audit events of this run. Derived
# from the calling script's file name (T1078_004_cloud_accounts.sh ->
# T1078.004) unless the caller already set it.
if [ -z "${MITRE_TECHNIQUE:-}" ]; then
    _caller="$(basename "${0:-}")"
    if [[ "$_caller" =~ ^(T[0-9]{4})(_([0-9]{3}))?_ ]]; then
        MITRE_TECHNIQUE="${BASH_REMATCH[1]}${BASH_REMATCH[3]:+.${BASH_REMATCH[3]}}"
    else
        MITRE_TECHNIQUE=""
    fi
    unset _caller
fi
export MITRE_TECHNIQUE

# 4. Helper Functions

# require_cmd <command> [hint] — fail fast with a clear message when a
# required external tool is missing from PATH. In simulation mode the
# tool is never invoked (see run_cmd), so the check is skipped.
require_cmd() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        return 0
    fi
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "ERROR: required command '$1' not found in PATH${2:+ ($2)}" >&2
        exit 1
    fi
}

# gcloud is needed by nearly every script in real (non-simulation) mode,
# so check for it once here. Simulation mode mocks gcloud/gsutil and
# needs no real tools. Other tools (gsutil, bq, ssh-keygen, curl) are
# checked lazily where they are used.
if [ "$SIMULATE_GCP" != "true" ]; then
    require_cmd gcloud "install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install"
fi

# sim_sleep <seconds> — wait for IAM / log propagation against real GCP.
# Simulated APIs are instantly consistent, so this is a no-op there.
sim_sleep() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        return 0
    fi
    sleep "$@"
}

# random_suffix [length] — lowercase alphanumeric suffix for unique
# resource names. Avoids `tr </dev/urandom | head -c N`, which dies with
# SIGPIPE (exit 141) under `set -o pipefail`.
random_suffix() {
    local len="${1:-6}" chars="abcdefghijklmnopqrstuvwxyz0123456789" out="" i
    for ((i = 0; i < len; i++)); do
        out+="${chars:RANDOM % ${#chars}:1}"
    done
    printf '%s\n' "$out"
}

# --- Simulation backend -----------------------------------------------------
# In simulation mode every wrapper below delegates to gcp_simulator.py,
# a stateful offline model of the gcloud/gsutil CLIs (see its docstring).
# State is shared by every call in a run via SIM_STATE_DIR; callers that
# chain scripts (e.g. a setup script followed by its attack script)
# export one SIM_STATE_DIR so the attack sees what the setup created.
GCP_SIMULATOR="${PROJECT_ROOT}/scripts/gcp_simulator.py"
if [ "$SIMULATE_GCP" = "true" ]; then
    require_python() {
        command -v python3 >/dev/null 2>&1 || { echo "ERROR: simulation mode requires python3" >&2; exit 1; }
    }
    require_python
    if [ -z "${SIM_STATE_DIR:-}" ]; then
        SIM_STATE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gcp-sim.XXXXXX")"
    fi
    export SIM_STATE_DIR
fi

_simulate() {
    python3 "$GCP_SIMULATOR" "$@"
}

run_gcloud() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        _simulate gcloud "$@"
    else
        gcloud "$@"
    fi
}

run_gsutil() {
    if [ "$SIMULATE_GCP" = "true" ]; then
        _simulate gsutil "$@"
    else
        require_cmd gsutil "install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install"
        gsutil "$@"
    fi
}

# run_cmd <tool> [args...] — run a non-gcloud external tool (ssh, curl,
# bq, nmap, ...) that talks to cloud resources. Simulation mode records
# the invocation (and returns a plausible response) instead of executing
# it, so no network traffic leaves the machine.
run_cmd() {
    local tool=$1
    shift
    if [ "$SIMULATE_GCP" = "true" ]; then
        _simulate "$tool" "$@"
        return
    fi
    require_cmd "$tool"
    "$tool" "$@"
}

# query_scc_findings [technique] — list ACTIVE Security Command Center
# findings from the detectors the coverage manifest maps to the technique
# (default: the calling script's technique). The categories live in one
# place (static/mitre/gcp-coverage-manifest.json) instead of being
# hard-coded, so every script queries real SCC finding categories.
# query_technique_telemetry [technique] — read the Cloud Audit Log entries
# the technique's detections match. The filter (each audit method and the
# audit log it is written to) comes from the coverage manifest, so this
# query cannot drift from what the detections look for.
query_technique_telemetry() {
    local tid="${1:-$MITRE_TECHNIQUE}" filter
    filter=$(python3 "${PROJECT_ROOT}/scripts/mitre_coverage.py" telemetry-filter "$tid") || {
        echo "[!] ${tid} is not in the coverage manifest; cannot resolve its telemetry." >&2
        return 1
    }
    echo "[*] Audit telemetry for ${tid}: ${filter}"
    run_gcloud logging read "$filter" --project="${PROJECT_ID:-${PROJECT_SECURE}}" --freshness=1h --limit=10 \
        --format="table(timestamp, protoPayload.methodName, protoPayload.authenticationInfo.principalEmail)" \
        || echo "[!] Could not read audit logs (needs logging.privateLogEntries.list for Data Access logs)."
}

query_scc_findings() {
    local tid="${1:-$MITRE_TECHNIQUE}" filter
    if [ -z "${ORG_ID}" ]; then
        echo "[*] ORG_ID not set: SCC findings are organization-scoped, set ORG_ID to query them."
        return 0
    fi
    filter=$(python3 "${PROJECT_ROOT}/scripts/mitre_coverage.py" scc-filter "$tid") || {
        echo "[!] ${tid} is not in the coverage manifest; cannot resolve its SCC detectors." >&2
        return 1
    }
    if [ -z "$filter" ]; then
        echo "[*] No built-in SCC detector maps to ${tid}; it has a custom detection instead"
        echo "    (static/mitre/detections/, deploy with scripts/deploy_alert_policies.sh)."
        return 0
    fi
    echo "[*] SCC detectors for ${tid}: ${filter}"
    run_gcloud scc findings list "${ORG_ID}" --location=global \
        --filter="state=\"ACTIVE\" AND (${filter})" --limit=5 \
        || echo "[!] Could not query SCC (needs securitycenter.findings.list on organizations/${ORG_ID})."
}

# --- Control validation -----------------------------------------------------
# Results of expect_blocked / expect_allowed are appended (JSON lines) to
# CONTROL_RESULTS_FILE so the dashboard can report which preventive
# controls were proven effective.
export CONTROL_RESULTS_FILE="${CONTROL_RESULTS_FILE:-${PROJECT_ROOT}/logs/control_results.json}"

_record_control() {
    local expected=$1 observed=$2 desc=$3 verdict=$4
    mkdir -p "$(dirname "$CONTROL_RESULTS_FILE")"
    local d=${desc//\\/\\\\}
    d=${d//\"/\\\"}
    printf '{"technique": "%s", "description": "%s", "expected": "%s", "observed": "%s", "verdict": "%s", "simulated": %s}\n' \
        "$MITRE_TECHNIQUE" "$d" "$expected" "$observed" "$verdict" "$SIMULATE_GCP" >> "$CONTROL_RESULTS_FILE"
}

CONTROL_FAILURES=0
CONTROL_CHECKS=0

# expect_blocked <description> <command...> — run an attack step that a
# hardened environment must prevent. PASS when the command fails, FAIL
# (a control gap) when it succeeds. Never aborts the script, even under
# `set -e`: outcomes are tallied and reported by finish_controls.
expect_blocked() {
    local desc=$1
    shift
    CONTROL_CHECKS=$((CONTROL_CHECKS + 1))
    if "$@"; then
        echo -e "\033[31m[CONTROL GAP]\033[0m expected BLOCKED but was ALLOWED: ${desc}" >&2
        _record_control BLOCKED ALLOWED "$desc" FAIL
        CONTROL_FAILURES=$((CONTROL_FAILURES + 1))
    else
        echo -e "\033[32m[CONTROL OK]\033[0m blocked as expected: ${desc}"
        _record_control BLOCKED BLOCKED "$desc" PASS
    fi
    return 0
}

# expect_allowed <description> <command...> — run a step that must
# succeed (e.g. an attack against the intentionally vulnerable default
# project, demonstrating the gap the secure scenario closes).
expect_allowed() {
    local desc=$1
    shift
    CONTROL_CHECKS=$((CONTROL_CHECKS + 1))
    if "$@"; then
        echo -e "\033[33m[EXPOSED]\033[0m allowed as expected: ${desc}"
        _record_control ALLOWED ALLOWED "$desc" PASS
    else
        echo -e "\033[31m[UNEXPECTED BLOCK]\033[0m expected ALLOWED but was BLOCKED: ${desc}" >&2
        _record_control ALLOWED BLOCKED "$desc" FAIL
        CONTROL_FAILURES=$((CONTROL_FAILURES + 1))
    fi
    return 0
}

# finish_controls — print the tally of expect_* checks; exit status is
# non-zero if any check did not behave as expected.
finish_controls() {
    echo "[*] Control checks: $((CONTROL_CHECKS - CONTROL_FAILURES))/${CONTROL_CHECKS} behaved as expected."
    [ "$CONTROL_FAILURES" -eq 0 ]
}

# Resolve the default project once, here, so the
# `${PROJECT_SECURE:-$(run_gcloud config get-value project)}` idiom used
# by the mapping scripts never has to run a failing command substitution
# under `set -e` (which would abort the script with no message). In
# simulation mode the mock answers; in real mode a missing project is a
# clear error, not a silent abort.
if [ -z "${PROJECT_SECURE:-}" ]; then
    PROJECT_SECURE=$(run_gcloud config get-value project 2>/dev/null) || true
    if [ -z "${PROJECT_SECURE}" ]; then
        echo "ERROR: no GCP project configured: set PROJECT_SECURE in config.env or run 'gcloud config set project <project-id>'." >&2
        exit 1
    fi
    export PROJECT_SECURE
fi

get_project_number() {
    local project_id="${1:?get_project_number requires a project ID}"
    if [ "$SIMULATE_GCP" = "true" ]; then
        run_gcloud projects describe "${project_id}" --format="get(projectNumber)" 2>/dev/null
        return 0
    fi
    # Fail fast: never proceed with a fake project number. Under
    # `set -e`, a failure here aborts the calling script; callers
    # that tolerate failure must handle the exit status explicitly.
    gcloud projects describe "${project_id}" --format="get(projectNumber)" 2>/dev/null \
        || { echo "ERROR: cannot resolve project number for '${project_id}' (does the project exist, and do you have permission to describe it?)" >&2; return 1; }
}
