#!/usr/bin/env bash
source "$(dirname "$0")/../common.sh"
# MITRE ATT&CK Mapping Script
# Technique: T1020.001 - Traffic Duplication
# Tactics: exfiltration
#
# Description:
# Adversaries may leverage traffic mirroring in order to automate data
# exfiltration over compromised infrastructure. In GCP this is Packet
# Mirroring: a policy that clones the traffic of selected instances or
# subnets to an internal load balancer fronting collector VMs the
# adversary controls.
#
# Active simulation: create a collector behind an internal load balancer,
# mirror a victim instance's traffic to it, validate the
# compute.packetMirrorings.insert audit event, then tear everything down.

PROJECT_ID="${PROJECT_SECURE:-mitre-secure}"
REGION="us-east1"
ZONE="us-east1-b"
SUFFIX="$(date +%s)-$(random_suffix 4)"
NETWORK="ttp-t1020-net-${SUFFIX}"
SUBNET="${NETWORK}-subnet"
VICTIM="ttp-t1020-victim-${SUFFIX}"
COLLECTOR_GROUP="ttp-t1020-collectors-${SUFFIX}"
HEALTH_CHECK="ttp-t1020-hc-${SUFFIX}"
BACKEND="ttp-t1020-backend-${SUFFIX}"
FORWARDING_RULE="ttp-t1020-ilb-${SUFFIX}"
POLICY="ttp-t1020-mirror-${SUFFIX}"

echo "====================================================================="
echo "Evaluating GCP Coverage for T1020.001 (Traffic Duplication)..."
echo "Tactics: exfiltration"
echo "====================================================================="

# 1. Prevention
# There is no org policy constraint that blocks Packet Mirroring; it is
# prevented with IAM (compute.packetMirrorings.* is only in
# roles/compute.packetMirroringAdmin / securityAdmin / owner) and IAM Deny
# policies. Inventory who holds those permissions:
echo "[*] Prevention: principals able to create Packet Mirroring policies..."
run_gcloud projects get-iam-policy "${PROJECT_ID}" \
    --flatten="bindings[].members" \
    --filter="bindings.role:(roles/compute.packetMirroringAdmin OR roles/compute.securityAdmin OR roles/owner)" \
    --format="table(bindings.role, bindings.members)"

# 2. Detection: no built-in SCC detector exists; alert on the audit event.
echo "[*] Detection: existing Packet Mirroring policies in ${REGION}..."
run_gcloud compute packet-mirrorings list --project "${PROJECT_ID}" --filter="region:${REGION}"

cleanup() {
    echo "[*] TEARDOWN: removing simulation resources..."
    run_gcloud compute packet-mirrorings delete "${POLICY}" --region="${REGION}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute forwarding-rules delete "${FORWARDING_RULE}" --region="${REGION}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute backend-services delete "${BACKEND}" --region="${REGION}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute health-checks delete "${HEALTH_CHECK}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute instance-groups unmanaged delete "${COLLECTOR_GROUP}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute instances delete "${VICTIM}" --zone="${ZONE}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute networks subnets delete "${SUBNET}" --region="${REGION}" --project "${PROJECT_ID}" --quiet || true
    run_gcloud compute networks delete "${NETWORK}" --project "${PROJECT_ID}" --quiet || true
}
trap cleanup EXIT

# --- SETUP ---
echo "[*] SETUP: network, victim instance and collector load balancer..."
run_gcloud compute networks create "${NETWORK}" --subnet-mode=custom --project "${PROJECT_ID}"
run_gcloud compute networks subnets create "${SUBNET}" --network="${NETWORK}" \
    --region="${REGION}" --range=10.20.0.0/24 --project "${PROJECT_ID}"
run_gcloud compute instances create "${VICTIM}" --zone="${ZONE}" --machine-type=e2-micro \
    --subnet="${SUBNET}" --no-address --project "${PROJECT_ID}"
run_gcloud compute instance-groups unmanaged create "${COLLECTOR_GROUP}" --zone="${ZONE}" --project "${PROJECT_ID}"
run_gcloud compute health-checks create tcp "${HEALTH_CHECK}" --port=80 --project "${PROJECT_ID}"
run_gcloud compute backend-services create "${BACKEND}" --load-balancing-scheme=INTERNAL \
    --protocol=TCP --health-checks="${HEALTH_CHECK}" --region="${REGION}" --project "${PROJECT_ID}"
run_gcloud compute backend-services add-backend "${BACKEND}" --instance-group="${COLLECTOR_GROUP}" \
    --instance-group-zone="${ZONE}" --region="${REGION}" --project "${PROJECT_ID}"
run_gcloud compute forwarding-rules create "${FORWARDING_RULE}" --load-balancing-scheme=INTERNAL \
    --backend-service="${BACKEND}" --is-mirroring-collector --network="${NETWORK}" \
    --subnet="${SUBNET}" --region="${REGION}" --ports=all --project "${PROJECT_ID}"

# --- EXECUTION ---
echo "[*] EXECUTION: mirroring the victim's traffic to the attacker collector..."
run_gcloud compute packet-mirrorings create "${POLICY}" --region="${REGION}" \
    --network="${NETWORK}" --collector-ilb="${FORWARDING_RULE}" \
    --mirrored-instances="projects/${PROJECT_ID}/zones/${ZONE}/instances/${VICTIM}" \
    --project "${PROJECT_ID}"

# --- VALIDATION ---
echo "[*] VALIDATION: the mirroring policy exists and was audit-logged..."
echo "[*] Detection: Security Command Center..."
query_scc_findings
echo "[*] Telemetry: Cloud Audit Log entries the detections match..."
query_technique_telemetry
POLICY_NAME=$(run_gcloud compute packet-mirrorings describe "${POLICY}" --region="${REGION}" \
    --project "${PROJECT_ID}" --format="value(name)")
if [ "${POLICY_NAME}" != "${POLICY}" ]; then
    echo "[-] FAILURE: packet mirroring policy ${POLICY} was not created." >&2
    exit 1
fi
echo "[+] Packet mirroring policy ${POLICY_NAME} is active."

sim_sleep 30
EVENTS=$(run_gcloud logging read \
    "protoPayload.methodName=\"v1.compute.packetMirrorings.insert\" AND protoPayload.resourceName:\"${POLICY}\"" \
    --project "${PROJECT_ID}" --limit=5 --format="value(protoPayload.methodName)")
if echo "${EVENTS}" | grep -q "packetMirrorings.insert"; then
    echo "[+] Telemetry confirmed: v1.compute.packetMirrorings.insert recorded in Admin Activity logs."
else
    echo "[!] Telemetry not yet visible (audit logs can take a few minutes to propagate)."
fi

echo "[+] T1020.001 simulation and coverage mapping complete."
