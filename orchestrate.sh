#!/usr/bin/env bash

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

echo -e "${COLOR_CYAN}========================================================${COLOR_RESET}"
echo -e "${COLOR_CYAN}🚀 GCP MITRE ATT&CK - Full Orchestration Runner${COLOR_RESET}"
echo -e "${COLOR_CYAN}========================================================${COLOR_RESET}"

# Ensure cleanup always runs on exit or error
trap 'echo -e "\n${COLOR_CYAN}[!] Test runner exiting. Invoking cleanup...${COLOR_RESET}"; ./cleanup.sh' EXIT INT TERM

# Make scripts executable
chmod +x scripts/*.sh scripts/mappings/*.sh

# Function to run a demo scenario
run_scenario() {
    local setup=$1
    local attack=$2
    local label=$3
    local sanitized_label=$(echo "$label" | sed 's/[^a-zA-Z0-9._-]/_/g')
    local log_file="$LOG_DIR/scenario_${sanitized_label}.log"

    echo -e "\n${COLOR_YELLOW}--- Scenario: $label ---${COLOR_RESET}"
    echo "Logs will be written to $log_file"
    
    {
        echo "=== Scenario: $label ==="
        echo "Timestamp: $(date)"
        echo "[*] Running Setup: $setup"
        ./scripts/"$setup"
        
        echo "[*] Running Attack: $attack"
        ./scripts/"$attack"
        echo -e "${COLOR_GREEN}[+] Scenario $label completed.${COLOR_RESET}"
        echo "=========================="
    } 2>&1 | tee "$log_file"
}

# 1. Run Demo Scenarios
echo -e "\n${COLOR_CYAN}Phase 1: Running Demo Scenarios...${COLOR_RESET}"

# Scenario 1: IAM and SA Keys
run_scenario "1a_default.sh" "1a.attack.sh" "1a (Default/Vulnerable)"
run_scenario "1b._secure.sh" "1b.attack.sh" "1b (Hardened/Secure)"

# Scenario 2: Compute and Persistence
run_scenario "2a_default.sh" "2a.attack.sh" "2a (Default/Vulnerable)"
run_scenario "2b._secure.sh" "2b.attack.sh" "2b (Hardened/Secure)"

# Scenario 3: Storage and Exfiltration
run_scenario "3a_default.sh" "3a.attack.sh" "3a (Default/Vulnerable)"
run_scenario "3b._secure.sh" "3b.attack.sh" "3b (Hardened/Secure)"

# Scenario 4: Org Policies
run_scenario "4a_default.sh" "4a.attack.sh" "4a (Default/Vulnerable)"
run_scenario "4b._secure.sh" "4b.attack.sh" "4b (Hardened/Secure)"

# 2. Run Mapping Coverage Tests
echo -e "\n${COLOR_CYAN}Phase 2: Running MITRE ATT&CK Mapping Tests...${COLOR_RESET}"
./scripts/mappings/run_coverage_tests.sh 2>&1 | tee "$LOG_DIR/coverage_tests.log"

echo -e "\n${COLOR_GREEN}========================================================${COLOR_RESET}"
echo -e "${COLOR_GREEN}✅ All tests and demonstrations completed!${COLOR_RESET}"
echo -e "${COLOR_GREEN}========================================================${COLOR_RESET}"
