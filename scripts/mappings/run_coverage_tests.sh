#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# Navigate to script directory
cd "$(dirname "$0")"

echo "========================================================"
echo "🛡️  GCP MITRE ATT&CK Matrix - Coverage Test Runner"
echo "========================================================"
echo "Executing all TTP mapping scripts..."

TOTAL=0
PASSED=0
FAILED=0
MISSING_IMPLEMENTATION=0

# Loop through all scripts
for script in *.sh; do
    # Skip if it's not a regular file or not executable, or if it is this runner
    if [[ ! -f "$script" || ! -x "$script" || "$script" == "run_coverage_tests.sh" ]]; then
        continue
    fi
    
    TOTAL=$((TOTAL+1))
    
    # Check if the script contains placeholders (meaning it's a skeleton)
    if grep -q "\[POLICY_NAME\]" "$script" || grep -q "\[SCC_CATEGORY\]" "$script"; then
        MISSING_IMPLEMENTATION=$((MISSING_IMPLEMENTATION+1))
    fi

    # Execute the script
    echo "--------------------------------------------------------"
    echo "Evaluating $script..."
    if "./$script"; then
        PASSED=$((PASSED+1))
    else
        echo "FAILED: $script"
        FAILED=$((FAILED+1))
    fi
done

echo ""
echo "========================================================"
echo "📊 COVERAGE SCORECARD"
echo "========================================================"
echo "Total TTPs Evaluated  : $TOTAL"
echo "Scripts Executed OK   : $PASSED"
echo "Execution Errors      : $FAILED"
echo "Pending Implementation: $MISSING_IMPLEMENTATION (Placeholder controls)"
echo "--------------------------------------------------------"

if [ "$TOTAL" -gt 0 ]; then
    EXEC_PERCENT=$((PASSED * 100 / TOTAL))
    IMPL_PERCENT=$(((TOTAL - MISSING_IMPLEMENTATION) * 100 / TOTAL))
    
    # Color-coded output based on implementation percentage
    COLOR_RESET="\033[0m"
    COLOR_RED="\033[31m"
    COLOR_GREEN="\033[32m"
    COLOR_YELLOW="\033[33m"
    
    echo -e "Execution Success Rate : ${COLOR_GREEN}${EXEC_PERCENT}%${COLOR_RESET}"
    
    # The actual implementation metric (27% default vs 100% target)
    if [ "$IMPL_PERCENT" -eq 100 ]; then
        echo -e "Actual Covered TTPs    : ${COLOR_GREEN}${IMPL_PERCENT}%${COLOR_RESET} (Target Achieved!)"
    elif [ "$IMPL_PERCENT" -gt 27 ]; then
        echo -e "Actual Covered TTPs    : ${COLOR_YELLOW}${IMPL_PERCENT}%${COLOR_RESET} (Progressing from 27%)"
    else
        echo -e "Actual Covered TTPs    : ${COLOR_RED}${IMPL_PERCENT}%${COLOR_RESET} (Baseline/Default state)"
    fi
fi
echo "========================================================"
