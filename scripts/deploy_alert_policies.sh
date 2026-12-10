#!/usr/bin/env bash
# deploy_alert_policies.sh - create or update one Cloud Monitoring
# log-based alert policy per MITRE ATT&CK detection.
#
# The policies are generated from the coverage manifest by
# `make artifacts` (scripts/mitre_coverage.py export-detections) into
# static/mitre/detections/cloud-monitoring/. Each carries the user label
# mitre_technique=<rule name>, so re-running this script updates the
# existing policy instead of creating a duplicate.
#
# Threshold detections alert on a labelled log-based metric (PromQL
# condition); their metric definitions live in
# static/mitre/detections/log-metrics/ and are created or updated first.
#
# Usage:
#   PROJECT_ID=my-project \
#   NOTIFICATION_CHANNELS=projects/my-project/notificationChannels/123,... \
#   ./scripts/deploy_alert_policies.sh [rule-name ...]
#
#   PROJECT_ID             project that hosts the alert policies (defaults
#                          to PROJECT_SECURE)
#   NOTIFICATION_CHANNELS  optional comma-separated notification channel
#                          resource names attached to every policy
#   POLICY_DIR             optional directory of AlertPolicy JSON files
#   METRIC_DIR             optional directory of LogMetric JSON files
#   INCLUDE_HUNTING        true to also deploy the per-technique hunting
#                          rules (cloud-monitoring-hunting/). They match
#                          routine administration too, so they are off by
#                          default.
#
# Pass rule names (for example mitre_t1098_004) to deploy a subset.

source "$(dirname "$0")/common.sh"

PROJECT_ID="${PROJECT_ID:-${PROJECT_SECURE:?set PROJECT_ID or PROJECT_SECURE}}"
NOTIFICATION_CHANNELS="${NOTIFICATION_CHANNELS:-}"
POLICY_DIR="${POLICY_DIR:-${PROJECT_ROOT}/static/mitre/detections/cloud-monitoring}"
METRIC_DIR="${METRIC_DIR:-${PROJECT_ROOT}/static/mitre/detections/log-metrics}"
HUNTING_DIR="${HUNTING_DIR:-${PROJECT_ROOT}/static/mitre/detections/cloud-monitoring-hunting}"
INCLUDE_HUNTING="${INCLUDE_HUNTING:-false}"

if [ ! -d "$POLICY_DIR" ]; then
    echo "ERROR: ${POLICY_DIR} does not exist; run 'make artifacts' first." >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    files=()
    for name in "$@"; do
        if [ -f "${HUNTING_DIR}/${name}.json" ]; then
            files+=("${HUNTING_DIR}/${name}.json")
        else
            files+=("${POLICY_DIR}/${name}.json")
        fi
    done
else
    files=("${POLICY_DIR}"/*.json)
    if [ "$INCLUDE_HUNTING" = "true" ]; then
        files+=("${HUNTING_DIR}"/*.json)
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/alert-policies.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

for file in "${files[@]}"; do
    if [ ! -f "$file" ]; then
        echo "ERROR: no alert policy ${file}" >&2
        exit 1
    fi
done

# Attach the notification channels (kept out of the committed JSON, which
# is project-independent) to every policy in one pass.
python3 - "$WORK_DIR" "$NOTIFICATION_CHANNELS" "${files[@]}" <<'PY'
import json, os, sys
out, channels, files = sys.argv[1], sys.argv[2], sys.argv[3:]
chans = [c.strip() for c in channels.split(",") if c.strip()]
for src in files:
    policy = json.load(open(src))
    policy["notificationChannels"] = chans
    json.dump(policy, open(os.path.join(out, os.path.basename(src)), "w"), indent=2)
PY

# Policies this repository already manages: "<rule name> <policy name>"
# per line, fetched once instead of once per policy.
existing_policies="$(run_gcloud alpha monitoring policies list --project="$PROJECT_ID" \
    --filter='userLabels.managed_by="gcp-mitre-attack"' \
    --format="value(userLabels.mitre_technique,name)")"

# Threshold rules' log-based metrics that already exist, also fetched once.
existing_metrics=""
if compgen -G "${METRIC_DIR}/*.json" >/dev/null; then
    existing_metrics="$(run_gcloud logging metrics list --project="$PROJECT_ID" \
        --filter='name:"mitre_"' --format="value(name)")"
fi

created=0
updated=0
metrics=0
for file in "${files[@]}"; do
    name="$(basename "$file" .json)"
    metric="${METRIC_DIR}/${name}.json"
    if [ -f "$metric" ]; then
        if grep -qxF "$name" <<<"$existing_metrics"; then
            echo "[*] Updating log-based metric ${name}"
            run_gcloud logging metrics update "$name" --project="$PROJECT_ID" --config-from-file="$metric"
        else
            echo "[*] Creating log-based metric ${name}"
            run_gcloud logging metrics create "$name" --project="$PROJECT_ID" --config-from-file="$metric"
        fi
        metrics=$((metrics + 1))
    fi
    policy="${WORK_DIR}/${name}.json"
    existing="$(awk -v n="$name" '$1 == n { print $2; exit }' <<<"$existing_policies")"
    if [ -n "$existing" ]; then
        echo "[*] Updating alert policy ${name} (${existing})"
        run_gcloud alpha monitoring policies update "$existing" --project="$PROJECT_ID" \
            --policy-from-file="$policy" --quiet
        updated=$((updated + 1))
    else
        echo "[*] Creating alert policy ${name}"
        run_gcloud alpha monitoring policies create --project="$PROJECT_ID" \
            --policy-from-file="$policy" --quiet
        created=$((created + 1))
    fi
done

echo "[+] Alert policies: ${created} created, ${updated} updated in ${PROJECT_ID} (${metrics} threshold metric(s))."
