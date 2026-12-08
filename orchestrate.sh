#!/usr/bin/env bash

# Run from the repository root regardless of the caller's directory.
cd "$(dirname "$0")"

# Source configuration and helpers
source scripts/common.sh

# Colors for output
COLOR_RESET="\033[0m"
COLOR_RED="\033[31m"
COLOR_GREEN="\033[32m"
COLOR_YELLOW="\033[33m"
COLOR_CYAN="\033[36m"

LOG_DIR="logs"
mkdir -p "$LOG_DIR"
# Fresh telemetry for this run (the dashboard reads these files).
: > "$LOG_DIR/audit_logs.json"
: > "$LOG_DIR/control_results.json"
export AUDIT_LOG_FILE="$PWD/$LOG_DIR/audit_logs.json"
export CONTROL_RESULTS_FILE="$PWD/$LOG_DIR/control_results.json"

echo -e "${COLOR_CYAN}========================================================${COLOR_RESET}"
echo -e "${COLOR_CYAN}🚀 GCP MITRE ATT&CK - Full Orchestration Runner${COLOR_RESET}"
echo -e "${COLOR_CYAN}========================================================${COLOR_RESET}"

# Ensure cleanup always runs on exit or error
trap 'echo -e "\n${COLOR_CYAN}[!] Test runner exiting. Invoking cleanup...${COLOR_RESET}"; ./cleanup.sh || true' EXIT INT TERM

# In simulation mode each GCP project gets its own simulator state, shared
# by every scenario that targets it — just like a real project, policies
# applied by 1b are still in force when 4b runs.
if [ "$SIMULATE_GCP" = "true" ]; then
    SIM_STATE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gcp-sim-orchestrate.XXXXXX")"
    mkdir -p "$SIM_STATE_ROOT/default" "$SIM_STATE_ROOT/secure"
fi

FAILED_SCENARIOS=()

# run_scenario <setup> <attack> <label> <default|secure>
run_scenario() {
    local setup=$1 attack=$2 label=$3 env=$4
    local sanitized_label
    sanitized_label=$(echo "$label" | sed 's/[^a-zA-Z0-9._-]/_/g')
    local log_file="$LOG_DIR/scenario_${sanitized_label}.log"
    if [ "$SIMULATE_GCP" = "true" ]; then
        export SIM_STATE_DIR="$SIM_STATE_ROOT/$env"
    fi

    echo -e "\n${COLOR_YELLOW}--- Scenario: $label ---${COLOR_RESET}"
    echo "Logs will be written to $log_file"

    if {
        echo "=== Scenario: $label ==="
        echo "Timestamp: $(date)"
        echo "[*] Running Setup: $setup"
        ./scripts/"$setup" &&
        echo "[*] Running Attack: $attack" &&
        ./scripts/"$attack"
    } 2>&1 | tee "$log_file"; then
        echo -e "${COLOR_GREEN}[+] Scenario $label completed: every control behaved as expected.${COLOR_RESET}"
    else
        echo -e "${COLOR_RED}[-] Scenario $label FAILED (see $log_file).${COLOR_RESET}"
        FAILED_SCENARIOS+=("$label")
    fi
}

# Make scripts executable
chmod +x scripts/*.sh scripts/mappings/*.sh

# 1. Run Demo Scenarios
echo -e "\n${COLOR_CYAN}Phase 1: Running Demo Scenarios...${COLOR_RESET}"

# Scenario 1: IAM and SA Keys
run_scenario "1a_default.sh" "1a.attack.sh" "1a (Default/Vulnerable)" default
run_scenario "1b._secure.sh" "1b.attack.sh" "1b (Hardened/Secure)" secure

# Scenario 2: Compute and Persistence
run_scenario "2a_default.sh" "2a.attack.sh" "2a (Default/Vulnerable)" default
run_scenario "2b._secure.sh" "2b.attack.sh" "2b (Hardened/Secure)" secure

# Scenario 3: Storage and Exfiltration
run_scenario "3a_default.sh" "3a.attack.sh" "3a (Default/Vulnerable)" default
run_scenario "3b._secure.sh" "3b.attack.sh" "3b (Hardened/Secure)" secure

# Scenario 4: Org Policies
run_scenario "4a_default.sh" "4a.attack.sh" "4a (Default/Vulnerable)" default
run_scenario "4b._secure.sh" "4b.attack.sh" "4b (Hardened/Secure)" secure

# 2. Run Mapping Coverage Tests
echo -e "\n${COLOR_CYAN}Phase 2: Running MITRE ATT&CK Mapping Tests...${COLOR_RESET}"
COVERAGE_OK=true
unset SIM_STATE_DIR
./scripts/mappings/run_coverage_tests.sh 2>&1 | tee "$LOG_DIR/coverage_tests.log" || COVERAGE_OK=false

if [ "$SIMULATE_GCP" = "true" ]; then
    rm -rf "$SIM_STATE_ROOT"
fi

echo
if [ ${#FAILED_SCENARIOS[@]} -eq 0 ] && [ "$COVERAGE_OK" = true ]; then
    echo -e "${COLOR_GREEN}========================================================${COLOR_RESET}"
    echo -e "${COLOR_GREEN}✅ All tests and demonstrations completed!${COLOR_RESET}"
    echo -e "${COLOR_GREEN}========================================================${COLOR_RESET}"
else
    echo -e "${COLOR_RED}========================================================${COLOR_RESET}"
    [ ${#FAILED_SCENARIOS[@]} -gt 0 ] && echo -e "${COLOR_RED}❌ Failed scenarios: ${FAILED_SCENARIOS[*]}${COLOR_RESET}"
    [ "$COVERAGE_OK" = true ] || echo -e "${COLOR_RED}❌ Mapping coverage tests reported failures${COLOR_RESET}"
    echo -e "${COLOR_RED}========================================================${COLOR_RESET}"
    exit 1
fi
