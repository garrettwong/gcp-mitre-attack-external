#!/usr/bin/env bash

source "$(dirname "$0")/../common.sh"

# automate_ttp_review.sh
# This script iterates through all files in the mappings/review subfolder
# and uses the Gemini CLI to review, migrate, refactor to active simulations, and test them.

REVIEW_DIR="./review"
MAPPINGS_DIR="."

# Check if review directory exists
if [ ! -d "$REVIEW_DIR" ]; then
    echo "Error: Review directory '$REVIEW_DIR' not found."
    exit 1
fi

# Iterate through all .sh files in the review folder
for file_path in "$REVIEW_DIR"/*.sh; do
    # Skip if no .sh files are found
    [ -e "$file_path" ] || continue

    file_name=$(basename "$file_path")
    
    echo "====================================================================="
    echo "Processing Technique: $file_name"
    echo "====================================================================="

    # Construct the prompt for the Gemini CLI
    # We use the relative path for the @ reference
    PROMPT="Review review/${file_name} and move the file to mappings folder. Review it to ensure it meets the MITRE ATTACK TTP intent, make fixes as needed to ensure it is an active simulation (include setup, execution, validation, and teardown), and then test and run it to verify success."

    # Invoke Gemini CLI
    # Note: 'gemini' assumes the CLI is in your PATH.
    gemini -y -p "$PROMPT"

    echo "Finished processing $file_name."
    echo ""
done

echo "====================================================================="
echo "Batch TTP Review and Migration Complete."
echo "====================================================================="
