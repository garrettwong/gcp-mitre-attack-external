#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"

# Executes every MITRE ATT&CK technique simulation (scripts/mappings/T*.sh)
# and prints a scorecard. Coverage figures come from the coverage manifest
# (static/mitre/gcp-coverage-manifest.json); the run exits non-zero if any
# simulation fails or the manifest does not validate.

cd "$(dirname "$0")"

echo "========================================================"
echo "🛡️  GCP MITRE ATT&CK Matrix - Coverage Test Runner"
echo "========================================================"
echo "Executing all TTP mapping scripts..."

TOTAL=0
PASSED=0
FAILED=0
FAILED_SCRIPTS=()

for script in T*.sh; do
    TOTAL=$((TOTAL + 1))
    echo "--------------------------------------------------------"
    echo "Evaluating $script..."
    # Each technique gets its own simulator state so one script's
    # resources never leak into another's validation.
    if [ "$SIMULATE_GCP" = "true" ]; then
        SIM_STATE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gcp-sim.XXXXXX")"
        export SIM_STATE_DIR
    fi
    if MITRE_TECHNIQUE="" "./$script"; then
        PASSED=$((PASSED + 1))
    else
        echo "FAILED: $script"
        FAILED=$((FAILED + 1))
        FAILED_SCRIPTS+=("$script")
    fi
    if [ "$SIMULATE_GCP" = "true" ]; then
        rm -rf "$SIM_STATE_DIR"
    fi
done

MANIFEST_OK=true
python3 "${PROJECT_ROOT}/scripts/mitre_coverage.py" validate || MANIFEST_OK=false
SUMMARY="$(python3 "${PROJECT_ROOT}/scripts/mitre_coverage.py" summary)"
read -r TECHNIQUES DETECTED PREVENTED < <(python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["total"], s["detected"], s["prevention_enforced"])' <<<"$SUMMARY")

echo ""
echo "========================================================"
echo "COVERAGE SCORECARD (offline simulator)"
echo "========================================================"
echo "Total TTPs Evaluated  : $TOTAL"
echo "Scripts Executed OK   : $PASSED"
echo "Execution Errors      : $FAILED"
echo "Active ATT&CK TTPs    : $TECHNIQUES"
echo "--------------------------------------------------------"

COLOR_RESET="\033[0m"
COLOR_RED="\033[31m"
COLOR_GREEN="\033[32m"
COLOR_YELLOW="\033[33m"
EXEC_PERCENT=0
if [ "$TOTAL" -gt 0 ]; then
    EXEC_PERCENT=$((PASSED * 100 / TOTAL))
fi
if [ "$FAILED" -eq 0 ]; then
    echo -e "Execution Success Rate : ${COLOR_GREEN}${EXEC_PERCENT}%${COLOR_RESET}"
else
    echo -e "Execution Success Rate : ${COLOR_RED}${EXEC_PERCENT}%${COLOR_RESET} (failed: ${FAILED_SCRIPTS[*]})"
fi
echo "Techniques detected    : ${DETECTED}/${TECHNIQUES} (SCC finding or custom detection)"
echo "Enforceable prevention : ${PREVENTED}/${TECHNIQUES}"
echo "========================================================"

[ "$FAILED" -eq 0 ] && [ "$MANIFEST_OK" = true ]
