#!/usr/bin/env python3
"""MITRE ATT&CK (IaaS) coverage tooling for Google Cloud.

The coverage manifest (static/mitre/gcp-coverage-manifest.json) maps every
active ATT&CK IaaS technique to:

* prevention  - Organization Policy constraints and other preventive controls
* detection   - Security Command Center finding categories, plus custom
                log-based detections (single-event or threshold) where Google
                Cloud has no built-in detector
* telemetry   - Cloud Audit Log methods (and other log sources) that record it

and to the simulation script under scripts/mappings/ that exercises it.

Sub-commands::

    validate          structural + catalog validation (non-zero exit on error)
    report            Markdown coverage matrix grouped by tactic
    navigator         MITRE ATT&CK Navigator layer (JSON)
    detections        log-based alert definitions derived from telemetry
    export-detections every detection as Cloud Monitoring alert policies,
                      Sigma, YARA-L 2.0 and Splunk saved searches
    terraform         data files (org policies, detections) read by the
                      Terraform modules under terraform/
    verify-telemetry  run every simulation offline and confirm it emits the
                      telemetry the manifest promises
    scc-filter TID    SCC --filter expression for one technique (used by
                      common.sh's query_scc_findings)
    telemetry-filter TID
                      Cloud Logging filter for the technique's audit
                      telemetry (used by common.sh's query_technique_telemetry)

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gcp_simulator  # noqa: E402
import logging_filter  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "static" / "mitre" / "gcp-coverage-manifest.json"
TECHNIQUES = ROOT / "static" / "mitre" / "iaas-techniques-array.json"
DETECTIONS_DIR = ROOT / "static" / "mitre" / "detections"
LIVE_VALIDATION = ROOT / "static" / "mitre" / "live-validation.json"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# ATT&CK v19 tactic order for the IaaS matrix.
TACTIC_ORDER = [
    "initial-access", "execution", "persistence", "privilege-escalation",
    "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "exfiltration", "impact",
]

# Organization Policy constraints that exist in Google Cloud. Validation
# rejects anything else, so a typo or an invented constraint (a check that
# could never find a policy) fails CI instead of silently passing.
KNOWN_CONSTRAINTS = frozenset({
    "compute.disableGlobalSerialPortAccess", "compute.disableGuestAttributesAccess",
    "compute.disableInternetNetworkEndpointGroup", "compute.disableNestedVirtualization",
    "compute.disableSerialPortAccess", "compute.disableSerialPortLogging",
    "compute.disableVpcExternalIpv6", "compute.disableVpcInternalIpv6",
    "compute.requireOsLogin", "compute.requireShieldedVm", "compute.requireVpcFlowLogs",
    "compute.restrictCloudNATUsage", "compute.restrictDedicatedInterconnectUsage",
    "compute.restrictLoadBalancerCreationForTypes", "compute.restrictPartnerInterconnectUsage",
    "compute.restrictProtocolForwardingCreationForTypes", "compute.restrictSharedVpcHostProjects",
    "compute.restrictSharedVpcSubnetworks", "compute.restrictVpcPeering",
    "compute.restrictVpnPeerIPs", "compute.restrictXpnProjectLienRemoval",
    "compute.skipDefaultNetworkCreation", "compute.storageResourceUseRestrictions",
    "compute.trustedImageProjects", "compute.vmCanIpForward", "compute.vmExternalIpAccess",
    "compute.disableSshInBrowser", "compute.restrictNonConfidentialComputing",
    "iam.allowedPolicyMemberDomains", "iam.allowServiceAccountCredentialLifetimeExtension",
    "iam.automaticIamGrantsForDefaultServiceAccounts", "iam.disableCrossProjectServiceAccountUsage",
    "iam.disableServiceAccountCreation", "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload", "iam.disableWorkloadIdentityClusterCreation",
    "iam.restrictCrossProjectServiceAccountLienRemoval", "iam.serviceAccountKeyExpiryHours",
    "iam.workloadIdentityPoolAwsAccounts", "iam.workloadIdentityPoolProviders",
    "iam.disableAuditLoggingExemption",
    "storage.publicAccessPrevention", "storage.retentionPolicySeconds",
    "storage.restrictAuthTypes", "storage.secureHttpTransport",
    "storage.softDeletePolicySeconds", "storage.uniformBucketLevelAccess",
    "gcp.detailedAuditLoggingMode", "gcp.disableCloudLogging", "gcp.resourceLocations",
    "gcp.restrictCmekCryptoKeyProjects", "gcp.restrictNonCmekServices",
    "gcp.restrictServiceUsage", "gcp.restrictTLSVersion",
    "sql.restrictAuthorizedNetworks", "sql.restrictPublicIp",
    "cloudfunctions.allowedIngressSettings", "cloudfunctions.allowedVpcConnectorEgressSettings",
    "cloudfunctions.requireVPCConnector",
    "run.allowedIngress", "run.allowedVPCEgress", "run.allowedBinaryAuthorizationPolicies",
    "essentialcontacts.allowedContactDomains", "resourcemanager.accessBoundaries",
    "resourcemanager.allowedExportDestinations", "resourcemanager.allowedImportSources",
    "cloudkms.allowedProtectionLevels", "cloudkms.disableBeforeDestroy",
    "cloudkms.minimumDestroyScheduledDuration", "appengine.disableCodeDownload",
    "cloudbuild.allowedWorkerPools",
})

# Security Command Center finding categories referenced by the manifest.
KNOWN_SCC = {
    "Event Threat Detection": frozenset({
        "Account has leaked credentials",
        "Brute Force: SSH",
        "Credential Access: External Member Added To Privileged Group",
        "Credential Access: Privileged Group Opened To Public",
        "Credential Access: Sensitive Role Granted To Hybrid Group",
        "Defense Evasion: Modify VPC Service Control",
        "Discovery: Service Account Self-Investigation",
        "Evasion: Access from Anonymizing Proxy",
        "Exfiltration: BigQuery Data Exfiltration",
        "Exfiltration: BigQuery Data Extraction",
        "Exfiltration: BigQuery Data to Google Drive",
        "Exfiltration: CloudSQL Data Exfiltration",
        "Impair Defenses: Strong Authentication Disabled",
        "Impair Defenses: Two Step Verification Disabled",
        "Initial Access: Dormant Service Account Action",
        "Initial Access: Dormant Service Account Key Created",
        "Initial Access: Excessive Permission Denied Actions",
        "Initial Access: Log4j Compromise Attempt",
        "Lateral Movement: Modified Boot Disk Attached to Instance",
        "Malware: Bad Domain",
        "Malware: Bad IP",
        "Malware: Cryptomining Bad Domain",
        "Malware: Cryptomining Bad IP",
        "Malware: Outgoing DoS",
        "Persistence: GCE Admin Added SSH Key",
        "Persistence: GCE Admin Added Startup Script",
        "Persistence: IAM Anomalous Grant",
        "Persistence: Impersonation Role Granted For Dormant Service Account",
        "Persistence: New Geography",
        "Persistence: New User Agent",
        "Persistence: Unmanaged Account Granted Sensitive Role",
        "Privilege Escalation: Anomalous Impersonation of Service Account for Admin Activity",
        "Privilege Escalation: Anomalous Multistep Service Account Delegation for Admin Activity",
        "Privilege Escalation: Anomalous Service Account Impersonator for Admin Activity",
        "Privilege Escalation: Dormant Service Account Granted Sensitive Role",
    }),
    "Security Health Analytics": frozenset({
        "AUDIT_CONFIG_NOT_MONITORED", "AUDIT_LOGGING_DISABLED", "BUCKET_CMEK_DISABLED",
        "COMPUTE_PROJECT_WIDE_SSH_KEYS_ALLOWED", "COMPUTE_SECURE_BOOT_DISABLED",
        "COMPUTE_SERIAL_PORTS_ENABLED", "DEFAULT_SERVICE_ACCOUNT_USED", "FIREWALL_NOT_MONITORED",
        "FULL_API_ACCESS", "IP_FORWARDING_ENABLED", "LOCKED_RETENTION_POLICY_NOT_SET",
        "LOG_NOT_EXPORTED", "MFA_NOT_ENFORCED", "NON_ORG_IAM_MEMBER", "OBJECT_VERSIONING_DISABLED",
        "OPEN_FIREWALL", "OPEN_RDP_PORT", "OPEN_SSH_PORT", "ORG_POLICY_LOCATION_RESTRICTION",
        "OS_LOGIN_DISABLED", "PRIMITIVE_ROLES_USED", "PUBLIC_BUCKET_ACL", "PUBLIC_COMPUTE_IMAGE",
        "PUBLIC_DATASET", "PUBLIC_IP_ADDRESS", "USER_MANAGED_SERVICE_ACCOUNT_KEY",
    }),
    "VM Threat Detection": frozenset({
        "Execution: Cryptocurrency Mining Combined Detection",
        "Execution: Cryptocurrency Mining Hash Match",
        "Execution: Cryptocurrency Mining YARA Rule",
    }),
    "Container Threat Detection": frozenset({
        "Execution: Added Binary Executed", "Execution: Malicious Script Executed",
        "Execution: Unexpected Child Shell",
    }),
}

CUSTOM_ENGINES = frozenset({"log_match", "log_threshold"})
SEVERITIES = ("CRITICAL", "ERROR", "WARNING")
CUSTOM_ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
# Metric label each threshold group-by field is extracted into.
GROUP_LABELS = {
    "protoPayload.authenticationInfo.principalEmail": "principal",
    "protoPayload.resourceName": "resource",
    "httpRequest.remoteIp": "remote_ip",
    "protoPayload.requestMetadata.callerIp": "caller_ip",
}
# Log sources the offline simulator emits. Detections over other sources
# (load balancer request logs) are tested against sample entries instead.
SIMULATED_LOG_NEEDLES = ("cloudaudit.googleapis.com", "/logs/auditd")

PREVENTION_TYPES = frozenset({
    "org_policy", "iam", "vpc_service_controls", "cloud_armor", "network",
    "configuration", "binary_authorization", "dlp", "tags", "hierarchical_firewall",
    "beyondcorp", "identity_platform",
})
TELEMETRY_LOGS = {
    "admin_activity": "cloudaudit.googleapis.com%2Factivity",
    "data_access": "cloudaudit.googleapis.com%2Fdata_access",
    "identity": "cloudaudit.googleapis.com%2Fdata_access",
}
NON_AUDIT_LOGS = frozenset({"guest", "vpc_flow", "http_load_balancer"})

TID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_manifest(path: Path = MANIFEST) -> Dict[str, Any]:
    with open(path) as fh:
        return json.load(fh, object_pairs_hook=OrderedDict)


def load_attack_techniques(path: Path = TECHNIQUES) -> Dict[str, Dict[str, Any]]:
    """Active (not revoked / deprecated) IaaS techniques keyed by ATT&CK ID."""
    with open(path) as fh:
        objects = json.load(fh)
    out: Dict[str, Dict[str, Any]] = {}
    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = [r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not ext:
            continue
        out[ext[0]["external_id"]] = {
            "name": obj["name"],
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
        }
    return out


def load_live_validation(path: Path = LIVE_VALIDATION) -> Dict[str, Dict[str, Any]]:
    """Techniques confirmed against a real Google Cloud project."""
    if not path.is_file():
        return {}
    with open(path) as fh:
        return json.load(fh).get("techniques", {})


def validate_live_validation(manifest: Dict[str, Any], records: Dict[str, Dict[str, Any]]) -> List[str]:
    errors = []
    for tid, rec in sorted(records.items()):
        if tid not in manifest["techniques"]:
            errors.append(f"live-validation: {tid} is not an active technique in the manifest")
        if not isinstance(rec, dict) or not DATE_RE.match(str(rec.get("date", ""))):
            errors.append(f"live-validation: {tid} needs a date (YYYY-MM-DD)")
        elif set(rec) - {"date", "notes"}:
            errors.append(f"live-validation: {tid} has unknown keys {sorted(set(rec) - {'date', 'notes'})}")
    return errors


def tid_sort_key(tid: str) -> Tuple[int, int]:
    base, _, sub = tid.partition(".")
    return int(base[1:]), int(sub or 0)


def script_technique_id(filename: str) -> Optional[str]:
    """``T1078_004_cloud_accounts.sh`` -> ``T1078.004``."""
    m = re.match(r"^(T\d{4})(?:_(\d{3}))?_", os.path.basename(filename))
    if not m:
        return None
    return m.group(1) + (f".{m.group(2)}" if m.group(2) else "")


# ---------------------------------------------------------------------------
# Coverage model
# ---------------------------------------------------------------------------

def audit_methods(entry: Dict[str, Any]) -> List[str]:
    return [t["method"] for t in entry.get("telemetry", []) if "method" in t]


def reproducible_methods(entry: Dict[str, Any]) -> List[str]:
    """Audit methods a gcloud-driven simulation can actually produce
    (telemetry marked ``"reproducible": false``, such as Workspace sign-in
    logs, is real but cannot be generated from the CLI)."""
    return [t["method"] for t in entry.get("telemetry", [])
            if "method" in t and t.get("reproducible", True)]


# Method names the offline simulator falls back to for commands it does not
# model. They are not real audit methods, so the manifest may not use them.
INVENTED_METHOD_RE = re.compile(r"^(gcloud\.|network\.|http\.|ssh\.|guest\.)|GenericMethod$")


# Preventive controls this repository can enforce or deploy. Everything
# else in the manifest (IAM least privilege, configuration practice) is
# guidance: worth doing, but not a control anything here enforces.
ENFORCED_PREVENTION = frozenset({"org_policy", "vpc_service_controls", "binary_authorization",
                                 "hierarchical_firewall", "cloud_armor"})


def prevention_strength(entry: Dict[str, Any]) -> str:
    """``enforced`` (an enforceable control), ``practice`` (guidance only)
    or ``none``."""
    types = {p.get("type") for p in entry.get("prevention", [])}
    if types & ENFORCED_PREVENTION:
        return "enforced"
    return "practice" if types else "none"


def coverage_level(entry: Dict[str, Any]) -> str:
    """Classify a technique's coverage.

    Detection means an alerting detector: a Security Command Center finding
    or a custom detection in the manifest. Audit telemetry alone is only
    ``visibility`` (it is exported for hunting, but nothing alerts on it).
    Prevention means an enforceable control (``ENFORCED_PREVENTION``).

    * ``prevent+detect`` - enforceable prevention and an alerting detection
    * ``detect``         - alerting detection; prevention is guidance or none
    * ``prevent``        - enforceable prevention only
    * ``visibility``     - telemetry only
    * ``none``
    """
    prevent = prevention_strength(entry) == "enforced"
    detect = bool(entry.get("detection"))
    if prevent and detect:
        return "prevent+detect"
    if detect:
        return "detect"
    if prevent:
        return "prevent"
    if entry.get("telemetry"):
        return "visibility"
    return "none"


def scc_detections(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [d for d in entry.get("detection", []) if d.get("type") == "scc"]


def custom_detections(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [d for d in entry.get("detection", []) if d.get("type") == "custom"]


def summarize(manifest: Dict[str, Any]) -> Dict[str, Any]:
    techniques = manifest["techniques"]
    levels: Dict[str, int] = {}
    strengths = {"enforced": 0, "practice": 0, "none": 0}
    by_tactic: Dict[str, Dict[str, int]] = {t: {"total": 0, "detected": 0} for t in TACTIC_ORDER}
    for entry in techniques.values():
        lvl = coverage_level(entry)
        levels[lvl] = levels.get(lvl, 0) + 1
        strengths[prevention_strength(entry)] += 1
        for tac in entry["tactics"]:
            bucket = by_tactic.setdefault(tac, {"total": 0, "detected": 0})
            bucket["total"] += 1
            if entry.get("detection"):
                bucket["detected"] += 1
    total = len(techniques)
    detected = sum(1 for e in techniques.values() if e.get("detection"))
    return {
        "total": total,
        "detected": detected,
        "detected_percent": round(100.0 * detected / total, 1) if total else 0.0,
        "scc_detected": sum(1 for e in techniques.values() if scc_detections(e)),
        "custom_detected": sum(1 for e in techniques.values() if custom_detections(e)),
        "prevention_enforced": strengths["enforced"],
        "prevention_practice_only": strengths["practice"],
        "prevention_none": strengths["none"],
        "with_org_policy": sum(1 for e in techniques.values()
                               if any(p["type"] == "org_policy" for p in e.get("prevention", []))),
        "levels": levels,
        "by_tactic": by_tactic,
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_custom_detection(d: Dict[str, Any]) -> List[str]:
    """Problems with one ``{"type": "custom", ...}`` detection."""
    errors: List[str] = []
    ident = d.get("id", "")
    if not isinstance(ident, str) or not CUSTOM_ID_RE.match(ident):
        errors.append(f"custom detection id {ident!r} must match {CUSTOM_ID_RE.pattern}")
    label = f"custom detection {ident!r}"
    if d.get("engine") not in CUSTOM_ENGINES:
        errors.append(f"{label}: engine must be one of {sorted(CUSTOM_ENGINES)}, got {d.get('engine')!r}")
    if not d.get("title"):
        errors.append(f"{label}: needs a title")
    if "simulated" in d and d["simulated"] is not False:
        errors.append(f"{label}: 'simulated' may only be false (the default is true)")
    if d.get("severity") not in SEVERITIES:
        errors.append(f"{label}: severity must be one of {list(SEVERITIES)}, got {d.get('severity')!r}")
    try:
        ast = logging_filter.parse(d.get("filter", ""))
        logging_filter.to_yaral(ast)
    except logging_filter.FilterError as exc:
        errors.append(f"{label}: filter: {exc}")
    thr = d.get("threshold")
    if d.get("engine") == "log_threshold":
        if not isinstance(thr, dict):
            errors.append(f"{label}: log_threshold needs a threshold")
        else:
            count, window, group = thr.get("count"), thr.get("window_seconds"), thr.get("group_by")
            if not isinstance(count, int) or isinstance(count, bool) or count < 2:
                errors.append(f"{label}: threshold count must be an integer >= 2")
            if not isinstance(window, int) or isinstance(window, bool) or not 60 <= window <= 86400 \
                    or window % 60:
                errors.append(f"{label}: threshold window_seconds must be a whole number of minutes, 60..86400")
            if group not in GROUP_LABELS:
                errors.append(f"{label}: threshold group_by must be one of {sorted(GROUP_LABELS)}")
    elif thr is not None:
        errors.append(f"{label}: only log_threshold detections take a threshold")
    return errors


def validate(manifest: Dict[str, Any], attack: Dict[str, Dict[str, Any]],
             root: Path = ROOT) -> List[str]:
    """Return a list of human-readable problems (empty == valid)."""
    errors: List[str] = []
    techniques = manifest.get("techniques", {})

    for tid in sorted(set(attack) - set(techniques), key=tid_sort_key):
        errors.append(f"{tid}: active ATT&CK IaaS technique missing from manifest")
    for tid in sorted(set(techniques) - set(attack), key=tid_sort_key):
        errors.append(f"{tid}: in manifest but not an active ATT&CK IaaS technique")

    for tid, entry in techniques.items():
        where = f"{tid}"
        if not TID_RE.match(tid):
            errors.append(f"{where}: malformed technique ID")
        ref = attack.get(tid)
        if ref:
            if entry.get("name") != ref["name"]:
                errors.append(f"{where}: name {entry.get('name')!r} != ATT&CK {ref['name']!r}")
            if sorted(entry.get("tactics", [])) != sorted(ref["tactics"]):
                errors.append(f"{where}: tactics {entry.get('tactics')} != ATT&CK {ref['tactics']}")
        script = entry.get("script", "")
        if not script:
            errors.append(f"{where}: no simulation script")
        else:
            path = root / script
            if not path.is_file():
                errors.append(f"{where}: script {script} does not exist")
            elif not os.access(path, os.X_OK):
                errors.append(f"{where}: script {script} is not executable")
            elif script_technique_id(script) != tid:
                errors.append(f"{where}: script {script} is named for {script_technique_id(script)}")

        # A technique may have no preventive control: listing one that does
        # not actually stop it would overstate coverage.
        for p in entry.get("prevention", []):
            ptype = p.get("type")
            if ptype not in PREVENTION_TYPES:
                errors.append(f"{where}: unknown prevention type {ptype!r}")
            if ptype == "org_policy":
                name = p.get("constraint", "").replace("constraints/", "", 1)
                if not p.get("constraint", "").startswith("constraints/") or name not in KNOWN_CONSTRAINTS:
                    errors.append(f"{where}: unknown org policy constraint {p.get('constraint')!r}")
            elif not p.get("description"):
                errors.append(f"{where}: {ptype} prevention needs a description")

        if not entry.get("detection"):
            errors.append(f"{where}: no SCC or custom detection (telemetry alone is not a detection)")
        custom_ids = set()
        for d in entry.get("detection", []):
            service, category = d.get("service"), d.get("category")
            if d.get("type") == "custom":
                errors += [f"{where}: {e}" for e in validate_custom_detection(d)]
                if d.get("id") in custom_ids:
                    errors.append(f"{where}: duplicate custom detection id {d.get('id')!r}")
                custom_ids.add(d.get("id"))
            elif d.get("type") != "scc":
                errors.append(f"{where}: detection type must be 'scc' or 'custom', got {d.get('type')!r}")
            elif service not in KNOWN_SCC:
                errors.append(f"{where}: unknown SCC service {service!r}")
            elif category not in KNOWN_SCC[service]:
                errors.append(f"{where}: unknown {service} category {category!r}")

        telemetry = entry.get("telemetry", [])
        if not telemetry:
            errors.append(f"{where}: no telemetry source")
        for tel in telemetry:
            log = tel.get("log")
            if INVENTED_METHOD_RE.search(tel.get("method", "")):
                errors.append(f"{where}: {tel['method']!r} is a simulator placeholder, not a real audit method")
            if "reproducible" in tel and (tel["reproducible"] is not False or not tel.get("note")):
                errors.append(f"{where}: telemetry 'reproducible' may only be false, with a note explaining why")
            if log in TELEMETRY_LOGS:
                if not tel.get("method"):
                    errors.append(f"{where}: {log} telemetry needs a method")
            elif log in NON_AUDIT_LOGS:
                if not tel.get("description"):
                    errors.append(f"{where}: {log} telemetry needs a description")
            else:
                errors.append(f"{where}: unknown telemetry log {log!r}")
        if not audit_methods(entry):
            errors.append(f"{where}: no Cloud Audit Log method (nothing a log-based alert can match)")

    for tid, info in manifest.get("deprecated", {}).items():
        if tid in techniques:
            errors.append(f"{tid}: listed as deprecated and as active")
        repl = info.get("replaced_by")
        if repl is not None and repl not in techniques:
            errors.append(f"{tid}: replaced_by {repl} is not an active technique")
        if not (root / info.get("script", "")).is_file():
            errors.append(f"{tid}: deprecated script {info.get('script')} does not exist")

    if not errors:
        for rule in detection_rules(manifest):
            try:
                ast = logging_filter.parse(rule["filter"])
                logging_filter.to_yaral(ast)
            except logging_filter.FilterError as exc:
                errors.append(f"{rule['technique']}: detection filter: {exc}")

    if not errors:
        errors += validate_org_policy_baseline(manifest)
        errors += validate_live_validation(manifest, load_live_validation(root / "static/mitre/live-validation.json"))

    mapped = {e.get("script") for e in techniques.values()}
    mapped |= {d.get("script") for d in manifest.get("deprecated", {}).values()}
    for path in sorted((root / "scripts" / "mappings").rglob("T*.sh")):
        rel = path.relative_to(root).as_posix()
        if rel not in mapped:
            errors.append(f"{rel}: simulation script not referenced by the manifest")
    return errors


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

def scc_filter(entry: Dict[str, Any]) -> str:
    cats = [d["category"] for d in scc_detections(entry)]
    return " OR ".join('category="{}"'.format(c.replace('"', '\\"')) for c in cats)


def render_report(manifest: Dict[str, Any], live: Optional[Dict[str, Dict[str, Any]]] = None) -> str:
    s = summarize(manifest)
    live = load_live_validation() if live is None else live
    lines = [
        "# GCP Coverage of the MITRE ATT&CK IaaS Matrix",
        "",
        "Generated by `scripts/mitre_coverage.py report` from",
        "`static/mitre/gcp-coverage-manifest.json`. Do not edit by hand.",
        "",
        f"* ATT&CK: {manifest['attack']['domain']} v{manifest['attack']['version']} ({manifest['attack']['platform']})",
        f"* Active techniques: **{s['total']}**",
        f"* With an alerting detection: **{s['detected']} / {s['total']}**: a built-in Security Command "
        f"Center detector for {s['scc_detected']}, a custom log-based detection for {s['custom_detected']}",
        f"* With an enforceable preventive control (Organization Policy, VPC Service Controls, Binary "
        f"Authorization, Cloud Armor, hierarchical firewall): **{s['prevention_enforced']} / {s['total']}**",
        f"* With prevention guidance only (IAM least privilege, configuration practice): "
        f"**{s['prevention_practice_only']}**",
        f"* With no known preventive control: **{s['prevention_none']}**",
        "",
        f"* Confirmed against a real Google Cloud project: **{len(live)} / {s['total']}** "
        f"(recorded in `static/mitre/live-validation.json`; everything else has only been run against "
        f"the offline simulator)",
        "",
        "Audit telemetry is listed for every technique and exported for hunting; on its own it does",
        "not count as detection.",
        "",
        "| Tactic | Techniques | Detected |",
        "|---|---:|---:|",
    ]
    for tac in TACTIC_ORDER:
        b = s["by_tactic"].get(tac, {"total": 0, "detected": 0})
        lines.append(f"| {tac} | {b['total']} | {b['detected']} |")
    lines.append("")
    for tac in TACTIC_ORDER:
        rows = [(tid, e) for tid, e in manifest["techniques"].items() if tac in e["tactics"]]
        if not rows:
            continue
        lines += [f"## {tac}", "", "| ID | Technique | Prevention | Detection (SCC / custom) | Audit telemetry | Simulation | Live-validated |",
                  "|---|---|---|---|---|---|---|"]
        for tid, e in sorted(rows, key=lambda r: tid_sort_key(r[0])):
            prev = "<br>".join(
                f"`{p['constraint']}`" if p["type"] == "org_policy" else f"{p['type']}: {p['description']}"
                for p in e["prevention"]) or "none known"
            det = "<br>".join(
                f"{d['category']} ({_abbr(d['service'])})" if d["type"] == "scc"
                else f"{d['title']} (custom, {_engine_label(d)})"
                for d in e["detection"])
            tel = "<br>".join(
                f"`{t['method']}`" + ("" if t.get("reproducible", True) else " (not reproducible from the CLI)")
                for t in e["telemetry"] if "method" in t)
            script = e["script"]
            validated = live.get(tid, {}).get("date", "no")
            lines.append(f"| {tid} | {e['name']} | {prev} | {det} | {tel} | "
                         f"[{Path(script).name}](../../{script}) | {validated} |")
        lines.append("")
    if manifest.get("deprecated"):
        lines += ["## Revoked / deprecated techniques", "", "| ID | Replaced by | Legacy script |", "|---|---|---|"]
        for tid, info in sorted(manifest["deprecated"].items(), key=lambda kv: tid_sort_key(kv[0])):
            lines.append(f"| {tid} | {info['replaced_by'] or '(deprecated, no replacement)'} | `{info['script']}` |")
        lines.append("")
    return "\n".join(lines)


def _engine_label(d: Dict[str, Any]) -> str:
    if d["engine"] == "log_threshold":
        t = d["threshold"]
        return f"≥{t['count']} per {GROUP_LABELS[t['group_by']]} in {t['window_seconds'] // 60} min"
    return "log match"


def _abbr(service: str) -> str:
    return {"Event Threat Detection": "ETD", "Security Health Analytics": "SHA",
            "VM Threat Detection": "VMTD", "Container Threat Detection": "CTD"}.get(service, service)


LEVEL_SCORES = {"prevent+detect": 100, "detect": 75, "prevent": 50, "visibility": 25, "none": 0}
LEVEL_COLORS = {"prevent+detect": "#34a853", "detect": "#4285f4", "prevent": "#fbbc05",
                "visibility": "#ff9800", "none": "#ea4335"}


def render_navigator(manifest: Dict[str, Any]) -> Dict[str, Any]:
    techniques = []
    for tid, e in manifest["techniques"].items():
        lvl = coverage_level(e)
        comment = "; ".join(filter(None, [
            "Prevent: " + ", ".join(p.get("constraint") or p["type"] for p in e["prevention"]),
            "Detect: " + ", ".join(d.get("category") or f"{d['title']} (custom)" for d in e["detection"]),
            "Audit: " + ", ".join(audit_methods(e)),
        ]))
        for tac in e["tactics"]:
            techniques.append({
                "techniqueID": tid, "tactic": tac, "score": LEVEL_SCORES[lvl],
                "color": LEVEL_COLORS[lvl], "comment": comment, "enabled": True,
                "metadata": [{"name": "coverage", "value": lvl}, {"name": "simulation", "value": e["script"]}],
                "showSubtechniques": False,
            })
    return {
        "name": "GCP MITRE ATT&CK IaaS Coverage",
        "versions": {"attack": manifest["attack"]["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Google Cloud preventive, detective and telemetry coverage of the ATT&CK IaaS matrix.",
        "filters": {"platforms": ["IaaS"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ea4335", "#fbbc05", "#34a853"], "minValue": 0, "maxValue": 100},
        "legendItems": [{"label": k, "color": v} for k, v in LEVEL_COLORS.items()],
        "showTacticRowBackground": True,
        "selectTechniquesAcrossTactics": True,
    }


# Alert severity by tactic (a technique takes its most severe tactic).
# Values are Cloud Monitoring AlertPolicy severities.
TACTIC_SEVERITY = {
    "impact": "CRITICAL", "exfiltration": "CRITICAL", "defense-impairment": "CRITICAL",
    "privilege-escalation": "ERROR", "credential-access": "ERROR", "persistence": "ERROR",
    "lateral-movement": "ERROR", "initial-access": "ERROR", "stealth": "ERROR", "execution": "ERROR",
    "discovery": "WARNING", "collection": "WARNING",
}
SEVERITY_RANK = {"CRITICAL": 3, "ERROR": 2, "WARNING": 1}
SIGMA_LEVEL = {"CRITICAL": "critical", "ERROR": "high", "WARNING": "medium"}
YARAL_SEVERITY = {"CRITICAL": "Critical", "ERROR": "High", "WARNING": "Medium"}
SPLUNK_SEVERITY = {"CRITICAL": 6, "ERROR": 5, "WARNING": 4}
# Fixed so regenerated Sigma rules are byte-for-byte stable.
SIGMA_DATE = "2026-12-10"
RULE_AUTHOR = "gcp-mitre-attack"
RULE_UUID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/garrettwong/gcp-mitre-attack-external")


def severity(entry: Dict[str, Any]) -> str:
    return max((TACTIC_SEVERITY[t] for t in entry["tactics"]), key=SEVERITY_RANK.__getitem__)


def attack_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def detection_rules(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every log-based detection, ordered by technique.

    Each technique gets one ``telemetry`` rule matching its audit methods,
    plus one rule per ``custom`` detection in the manifest. ``kind`` is
    ``purpose`` is ``alert`` for custom detections and ``hunting`` for the
    telemetry rules, which also match routine administration and are not
    deployed as paging alerts by default. ``kind`` is
    ``log_match`` (alert on every matching entry) or ``log_threshold``
    (alert when ``threshold.count`` entries share a ``group_by`` value
    within ``threshold.window_seconds``)."""
    rules = []
    for tid, e in sorted(manifest["techniques"].items(), key=lambda kv: tid_sort_key(kv[0])):
        clauses = []
        for t in e["telemetry"]:
            if t.get("method"):
                clauses.append(f'(logName:"{TELEMETRY_LOGS[t["log"]]}" AND protoPayload.methodName="{t["method"]}")')
        base = f"mitre_{tid.replace('.', '_').lower()}"
        rules.append({
            "technique": tid,
            "name": base,
            "title": f"{tid} {e['name']}",
            "description": f"MITRE ATT&CK {tid} {e['name']} ({', '.join(e['tactics'])})",
            "tactics": list(e["tactics"]),
            "severity": severity(e),
            "source": "telemetry",
            # Matches routine API calls as well as attacks: for hunting and
            # dashboards, not for paging.
            "purpose": "hunting",
            "kind": "log_match",
            "simulated": bool(reproducible_methods(e)),
            "filter": " OR ".join(clauses),
        })
        for d in custom_detections(e):
            rule = {
                "technique": tid,
                "name": f"{base}_{d['id']}",
                "title": f"{tid} {d['title']}",
                "description": f"MITRE ATT&CK {tid} {e['name']}: {d['title']} ({', '.join(e['tactics'])})",
                "tactics": list(e["tactics"]),
                "severity": d["severity"],
                "source": "custom",
                "purpose": "alert",
                "kind": d["engine"],
                "simulated": d.get("simulated", True),
                "filter": d["filter"],
            }
            if d["engine"] == "log_threshold":
                rule["threshold"] = dict(d["threshold"])
            rules.append(rule)
    return rules


def is_simulated(rule: Dict[str, Any]) -> bool:
    """Whether the offline simulator emits the logs this rule reads: the
    rule is not marked unsimulated, and every logName it constrains is an
    audit or guest auditd log."""
    if not rule.get("simulated", True):
        return False
    logs = [leaf[3] for leaf in logging_filter.leaves(logging_filter.parse(rule["filter"]))
            if leaf[1] == "logName"]
    return all(any(n in str(v) for n in SIMULATED_LOG_NEEDLES) for v in logs)


def group_label(rule: Dict[str, Any]) -> str:
    return GROUP_LABELS[rule["threshold"]["group_by"]]


def _window(seconds: int) -> str:
    return f"{seconds // 3600}h" if seconds % 3600 == 0 else f"{seconds // 60}m"


def render_detections_gcloud(rules: Sequence[Dict[str, Any]]) -> str:
    out = ["#!/usr/bin/env bash",
           "# Generated by scripts/mitre_coverage.py detections --format gcloud",
           "# Creates one log-based metric per MITRE ATT&CK detection. To page on",
           "# them, deploy the matching alert policies with",
           "# scripts/deploy_alert_policies.sh (which also creates the labelled",
           "# metrics that threshold detections need).",
           "set -euo pipefail",
           'PROJECT_ID="${PROJECT_ID:?set PROJECT_ID}"',
           'METRIC_DIR="$(cd "$(dirname "$0")/.." && pwd)/static/mitre/detections/log-metrics"', ""]
    for r in rules:
        out.append(f"gcloud logging metrics create {r['name']} --project=\"${{PROJECT_ID}}\" \\")
        if r["kind"] == "log_threshold":
            out.append(f"    --config-from-file=\"${{METRIC_DIR}}/{r['name']}.json\"")
            continue
        flt = r["filter"].replace("'", "'\\''")
        out.append(f"    --description='{r['description']}' \\")
        out.append(f"    --log-filter='{flt}'")
    return "\n".join(out) + "\n"


# -- Exports for alerting and other SIEMs ------------------------------------

def _rule_doc(rule: Dict[str, Any]) -> str:
    text = (f"**MITRE ATT&CK [{rule['technique']}]({attack_url(rule['technique'])})**: {rule['title']}\n\n"
            f"Tactics: {', '.join(rule['tactics'])}.\n\n")
    if rule["kind"] == "log_threshold":
        t = rule["threshold"]
        text += (f"Fires when at least {t['count']} matching entries share one `{t['group_by']}` "
                 f"within {_window(t['window_seconds'])}. The threshold is a starting point, not a "
                 f"measured value: tune it against your own baseline.\n\n")
    if rule["purpose"] == "hunting":
        text += ("Hunting rule: it matches every call to the technique's audited API methods, "
                 "including routine administration. Deploy it as an alert only after scoping it "
                 "(for example by principal or project).\n\n")
    return text + (f"Generated by gcp-mitre-attack from `static/mitre/gcp-coverage-manifest.json`. "
                   f"Matching log filter:\n\n```\n{rule['filter']}\n```")


def render_log_metric(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Labelled counter LogMetric a threshold rule's alert policy reads
    (``gcloud logging metrics create --config-from-file``)."""
    field, label = rule["threshold"]["group_by"], group_label(rule)
    return {
        "name": rule["name"],
        "description": rule["description"],
        "filter": rule["filter"],
        "metricDescriptor": {
            "metricKind": "DELTA", "valueType": "INT64", "unit": "1",
            "labels": [{"key": label, "valueType": "STRING", "description": f"Value of {field}"}],
        },
        "labelExtractors": {label: f"EXTRACT({field})"},
    }


def promql_query(rule: Dict[str, Any]) -> str:
    t = rule["threshold"]
    metric = "logging_googleapis_com:user_" + rule["name"]
    return (f"sum by ({group_label(rule)}) (increase({metric}[{_window(t['window_seconds'])}])) "
            f">= {t['count']}")


def render_alert_policy(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Cloud Monitoring alert policy (AlertPolicy JSON, as accepted by
    ``gcloud alpha monitoring policies create --policy-from-file``):
    log-based for ``log_match`` rules, PromQL over the rule's log-based
    metric for ``log_threshold`` rules."""
    if rule["kind"] == "log_threshold":
        condition = {
            "displayName": f"{rule['technique']} threshold",
            "conditionPrometheusQueryLanguage": {
                "query": promql_query(rule), "duration": "0s", "evaluationInterval": "60s"},
        }
        strategy: Dict[str, Any] = {"autoClose": "1800s"}
    else:
        condition = {
            "displayName": f"{rule['technique']} log match",
            "conditionMatchedLog": {
                "filter": rule["filter"],
                "labelExtractors": _label_extractors(rule),
            },
        }
        # Log-based alerts require a notification rate limit.
        strategy = {"notificationRateLimit": {"period": "300s"}, "autoClose": "1800s"}
    return {
        "displayName": f"MITRE ATT&CK {rule['title']}",
        "documentation": {"content": _rule_doc(rule), "mimeType": "text/markdown"},
        "userLabels": {"managed_by": "gcp-mitre-attack", "mitre_technique": rule["name"]},
        "conditions": [condition],
        "combiner": "OR",
        "alertStrategy": strategy,
        "severity": rule["severity"],
        "enabled": True,
    }


def _label_extractors(rule: Dict[str, Any]) -> Dict[str, str]:
    if "textPayload" in logging_filter.fields(logging_filter.parse(rule["filter"])):
        return {"instance_id": "EXTRACT(resource.labels.instance_id)", "command": "EXTRACT(textPayload)"}
    return {
        "principal": "EXTRACT(protoPayload.authenticationInfo.principalEmail)",
        "method": "EXTRACT(protoPayload.methodName)",
        "resource": "EXTRACT(protoPayload.resourceName)",
    }


_YAML_PLAIN_KEY = re.compile(r"^[A-Za-z_][\w.|-]*$")


def _yaml(obj: Any, indent: int = 0) -> List[str]:
    """Minimal YAML emitter (dicts, lists, scalars); strings are emitted as
    JSON strings, which are valid YAML double-quoted scalars."""
    pad = "  " * indent
    lines: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = k if _YAML_PLAIN_KEY.match(k) else json.dumps(k)
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{key}:")
                lines += _yaml(v, indent + 1)
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(v)}")
    else:
        for v in obj:
            if isinstance(v, (dict, list)) and v:
                sub = _yaml(v, indent + 1)
                lines.append(f"{pad}- {sub[0].strip()}")
                lines += sub[1:]
            else:
                lines.append(f"{pad}- {_yaml_scalar(v)}")
    return lines


def _yaml_scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, (dict, list)):
        return "{}" if isinstance(v, dict) else "[]"
    return json.dumps(v)


def _logsource(rule: Dict[str, Any]) -> Dict[str, str]:
    flt = rule["filter"]
    if 'logName:"/logs/auditd"' in flt:
        return {"product": "linux", "service": "auditd"}
    if 'logName:"/logs/requests"' in flt:
        return {"product": "gcp", "service": "gcp.loadbalancing"}
    return {"product": "gcp", "service": "gcp.audit"}


def render_sigma(rule: Dict[str, Any]) -> str:
    """A Sigma rule; threshold rules add a Sigma ``event_count``
    correlation over it (a second YAML document)."""
    detection = logging_filter.to_sigma(logging_filter.parse(rule["filter"]))
    threshold = rule["kind"] == "log_threshold"
    doc = {
        "title": f"GCP {rule['title']}",
        "id": str(uuid.uuid5(RULE_UUID_NAMESPACE, rule["name"])),
        "status": "experimental",
        "description": f"Detects activity for {rule['description']}.",
        "references": [attack_url(rule["technique"])],
        "author": RULE_AUTHOR,
        "date": "@@DATE@@",
        "tags": [f"attack.{t}" for t in rule["tactics"]] + [f"attack.{rule['technique'].lower()}"],
        "logsource": _logsource(rule),
        "detection": detection,
        "falsepositives": ["Legitimate administrative activity; tune by principal, project or resource."],
        "level": SIGMA_LEVEL[rule["severity"]] if rule["purpose"] == "alert" else "low",
    }
    if rule["purpose"] == "hunting":
        doc["falsepositives"] = ["Routine administration: this rule matches every call to the "
                                 "technique's audited API methods. Use it for hunting, not alerting."]
    docs = [doc]
    if threshold:
        doc = {"name": rule["name"], **doc}
        doc["title"] += " (events)"
        doc["level"] = "informational"
        t = rule["threshold"]
        docs = [doc, {
            "title": f"GCP {rule['title']}",
            "id": str(uuid.uuid5(RULE_UUID_NAMESPACE, rule["name"] + "/correlation")),
            "status": "experimental",
            "description": f"Detects {rule['description']}: at least {t['count']} events per "
                           f"{t['group_by']} within {_window(t['window_seconds'])}.",
            "references": [attack_url(rule["technique"])],
            "author": RULE_AUTHOR,
            "date": "@@DATE@@",
            "tags": doc["tags"],
            "correlation": {
                "type": "event_count",
                "rules": [rule["name"]],
                "group-by": [t["group_by"]],
                "timespan": _window(t["window_seconds"]),
                "condition": {"gte": t["count"]},
            },
            "falsepositives": doc["falsepositives"],
            "level": SIGMA_LEVEL[rule["severity"]],
        }]
    text = "---\n".join("\n".join(_yaml(d)) + "\n" for d in docs)
    return text.replace('"@@DATE@@"', SIGMA_DATE)


def render_yaral(rule: Dict[str, Any]) -> str:
    events = logging_filter.to_yaral(logging_filter.parse(rule["filter"]))
    meta = [
        ("author", RULE_AUTHOR),
        ("description", rule["description"]),
        ("reference", attack_url(rule["technique"])),
        ("mitre_attack_tactic", ", ".join(rule["tactics"])),
        ("mitre_attack_technique", rule["technique"]),
        ("severity", YARAL_SEVERITY[rule["severity"]] if rule["purpose"] == "alert" else "Informational"),
        ("purpose", rule["purpose"]),
        ("source", "static/mitre/gcp-coverage-manifest.json"),
    ]
    lines = [f"rule {rule['name']} {{", "  meta:"]
    lines += [f"    {k} = {json.dumps(v)}" for k, v in meta]
    lines += ["", "  events:", f"    {events}"]
    if rule["kind"] == "log_threshold":
        t = rule["threshold"]
        udm = logging_filter.FIELDS[t["group_by"]]["yaral"]
        lines += [f"    $group = $e.{udm}", "", "  match:",
                  f"    $group over {_window(t['window_seconds'])}", "",
                  "  outcome:", "    $event_count = count_distinct($e.metadata.id)", "",
                  "  condition:", f"    #e >= {t['count']}", "}"]
    else:
        lines += ["", "  condition:", "    $e", "}"]
    return "\n".join(lines) + "\n"


def render_splunk(rules: Sequence[Dict[str, Any]]) -> str:
    out = ["# Generated by scripts/mitre_coverage.py export-detections. Do not edit by hand.",
           "# Splunk saved searches (savedsearches.conf) for the MITRE ATT&CK IaaS detections.",
           "# Assumes Google Cloud logs arrive through the Splunk Add-on for Google Cloud",
           '# Platform Pub/Sub input (sourcetype="google:gcp:pubsub:message", LogEntry under data.*).',
           ""]
    for r in rules:
        where = logging_filter.to_splunk(logging_filter.parse(r["filter"]))
        search = f'search = sourcetype="google:gcp:pubsub:message" | where {where} '
        if r["kind"] == "log_threshold":
            t = r["threshold"]
            field = logging_filter.FIELDS[t["group_by"]]["splunk"]
            minutes = t["window_seconds"] // 60
            search += (f'| stats count by {field} | where count>={t["count"]} '
                       f'| eval mitre_technique="{r["technique"]}"')
            schedule = [f"cron_schedule = */{minutes} * * * *" if minutes < 60 else "cron_schedule = 0 * * * *",
                        f"dispatch.earliest_time = -{minutes}m"]
        else:
            search += (f'| eval mitre_technique="{r["technique"]}" '
                       "| table _time mitre_technique data.protoPayload.authenticationInfo.principalEmail "
                       "data.protoPayload.methodName data.protoPayload.resourceName data.textPayload")
            schedule = ["cron_schedule = */15 * * * *", "dispatch.earliest_time = -15m"]
        out += [
            f"[MITRE ATT&CK {r['title']}]",
            f"description = {r['description']}. {attack_url(r['technique'])}",
            search,
            *schedule,
            "dispatch.latest_time = now",
            # Hunting searches are saved but not scheduled as alerts.
            f"enableSched = {1 if r['purpose'] == 'alert' else 0}",
            "counttype = number of events",
            "relation = greater than",
            "quantity = 0",
            f"alert.severity = {SPLUNK_SEVERITY[r['severity']]}",
            "alert.track = 1",
            "",
        ]
    return "\n".join(out)


def render_detection_exports(rules: Sequence[Dict[str, Any]]) -> Dict[str, str]:
    """Every export file, keyed by its path relative to the export root."""
    files: Dict[str, str] = {}
    for r in rules:
        policy_dir = "cloud-monitoring" if r["purpose"] == "alert" else "cloud-monitoring-hunting"
        files[f"{policy_dir}/{r['name']}.json"] = json.dumps(render_alert_policy(r), indent=2) + "\n"
        if r["kind"] == "log_threshold":
            files[f"log-metrics/{r['name']}.json"] = json.dumps(render_log_metric(r), indent=2) + "\n"
        files[f"sigma/{r['name']}.yml"] = render_sigma(r)
        files[f"yara-l/{r['name']}.yaral"] = render_yaral(r)
    files["splunk/savedsearches.conf"] = render_splunk(rules)
    return files


EXPORT_SUBDIRS = ("cloud-monitoring", "cloud-monitoring-hunting", "log-metrics", "sigma", "yara-l", "splunk")


def write_detection_exports(rules: Sequence[Dict[str, Any]], outdir: Path) -> List[Path]:
    """Write every export under ``outdir``, removing stale generated files."""
    files = render_detection_exports(rules)
    for sub in EXPORT_SUBDIRS:
        d = outdir / sub
        if d.is_dir():
            for old in d.iterdir():
                if old.is_file() and f"{sub}/{old.name}" not in files:
                    old.unlink()
    written = []
    for rel, text in sorted(files.items()):
        path = outdir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        written.append(path)
    return written


def method_log_ids(manifest: Dict[str, Any]) -> Dict[str, str]:
    """Audit method -> Cloud Logging log ID, from the manifest telemetry."""
    out: Dict[str, str] = {}
    for e in manifest["techniques"].values():
        for t in e["telemetry"]:
            if t.get("method"):
                out.setdefault(t["method"], TELEMETRY_LOGS[t["log"]])
    return out


def simulation_log_entries(events: Sequence[Dict[str, Any]], manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Simulator events as Cloud Logging LogEntries: audit events in the
    audit log (Admin Activity / Data Access) the manifest says their method
    lands in, guest executions as Ops Agent auditd entries."""
    logs = method_log_ids(manifest)
    return [gcp_simulator.to_log_entry(ev, logs.get(ev.get("method", ""), gcp_simulator.AUDIT_LOG_ACTIVITY))
            for ev in events]


def firing_rules(rules: Sequence[Dict[str, Any]], entries: Sequence[Dict[str, Any]]) -> List[str]:
    """Names of the rules whose filter matches at least one entry. (For a
    threshold rule this is "the filter counts these events"; the count
    itself is enforced by the alerting back end.)"""
    out = []
    for r in rules:
        ast = logging_filter.parse(r["filter"])
        if any(logging_filter.evaluate(ast, e) for e in entries):
            out.append(r["name"])
    return out


# ---------------------------------------------------------------------------
# Terraform baseline (data consumed by the modules under terraform/)
# ---------------------------------------------------------------------------

TERRAFORM_BASELINE_DIR = ROOT / "terraform" / "baseline"

# How the secure baseline sets every Organization Policy constraint the
# manifest uses as a preventive control.
#   enforce          boolean constraint, enforced
#   deny_all         list constraint, every value denied
#   allowed_values / denied_values
#                    list constraint with a safe default
#   input            list constraint with no safe universal default: the
#                    module applies it only when the caller supplies values
#                    (``example`` shows the expected form)
#   optional         disruptive enough that callers opt in explicitly
ORG_POLICY_BASELINE: Dict[str, Dict[str, Any]] = {
    "cloudfunctions.allowedIngressSettings": {"allowed_values": ["ALLOW_INTERNAL_ONLY", "ALLOW_INTERNAL_AND_GCLB"]},
    "cloudfunctions.requireVPCConnector": {"enforce": True},
    "compute.disableGlobalSerialPortAccess": {"enforce": True},
    "compute.disableSerialPortAccess": {"enforce": True},
    "compute.requireOsLogin": {"enforce": True},
    "compute.requireShieldedVm": {"enforce": True},
    "compute.trustedImageProjects": {"allowed_values": ["projects/debian-cloud", "projects/cos-cloud",
                                                       "projects/ubuntu-os-cloud", "projects/rocky-linux-cloud"]},
    "compute.vmCanIpForward": {"deny_all": True},
    "compute.vmExternalIpAccess": {"deny_all": True},
    "gcp.resourceLocations": {"input": "allowed_values", "example": ["in:us-locations"]},
    "gcp.restrictCmekCryptoKeyProjects": {"input": "allowed_values", "example": ["under:projects/KMS_PROJECT_ID"]},
    "iam.allowServiceAccountCredentialLifetimeExtension": {"deny_all": True},
    "iam.disableAuditLoggingExemption": {"enforce": True},
    "iam.allowedPolicyMemberDomains": {"input": "allowed_values", "example": ["C0123abcd"]},
    "iam.automaticIamGrantsForDefaultServiceAccounts": {"enforce": True},
    "iam.disableServiceAccountCreation": {"enforce": True, "optional": True},
    "iam.disableServiceAccountKeyCreation": {"enforce": True},
    "iam.disableServiceAccountKeyUpload": {"enforce": True},
    "iam.serviceAccountKeyExpiryHours": {"allowed_values": ["24h"]},
    "iam.workloadIdentityPoolAwsAccounts": {"deny_all": True},
    "iam.workloadIdentityPoolProviders": {"input": "allowed_values",
                                          "example": ["https://token.actions.githubusercontent.com"]},
    "run.allowedIngress": {"allowed_values": ["internal", "internal-and-cloud-load-balancing"]},
    "sql.restrictAuthorizedNetworks": {"enforce": True},
    "sql.restrictPublicIp": {"enforce": True},
    "storage.publicAccessPrevention": {"enforce": True},
    "storage.retentionPolicySeconds": {"input": "allowed_values", "example": ["2592000"]},
    "storage.softDeletePolicySeconds": {"allowed_values": ["604800", "2592000", "7776000"]},
    "storage.uniformBucketLevelAccess": {"enforce": True},
}
ORG_POLICY_SPEC_KEYS = frozenset({"enforce", "deny_all", "allowed_values", "denied_values", "input",
                                  "example", "optional"})


def manifest_constraints(manifest: Dict[str, Any]) -> Dict[str, List[str]]:
    """Organization Policy constraint -> techniques it prevents."""
    out: Dict[str, List[str]] = {}
    for tid, e in sorted(manifest["techniques"].items(), key=lambda kv: tid_sort_key(kv[0])):
        for p in e["prevention"]:
            if p["type"] == "org_policy":
                out.setdefault(p["constraint"].replace("constraints/", "", 1), []).append(tid)
    return out


def validate_org_policy_baseline(manifest: Dict[str, Any],
                                 baseline: Optional[Dict[str, Dict[str, Any]]] = None) -> List[str]:
    baseline = ORG_POLICY_BASELINE if baseline is None else baseline
    errors = []
    used = manifest_constraints(manifest)
    for c in sorted(set(used) - set(baseline)):
        errors.append(f"constraints/{c}: used by {', '.join(used[c])} but has no Terraform baseline setting")
    for c in sorted(set(baseline) - set(used)):
        errors.append(f"constraints/{c}: Terraform baseline setting for a constraint the manifest does not use")
    for c, spec in sorted(baseline.items()):
        extra = set(spec) - ORG_POLICY_SPEC_KEYS
        if extra:
            errors.append(f"constraints/{c}: unknown baseline keys {sorted(extra)}")
        modes = [k for k in ("enforce", "deny_all", "allowed_values", "denied_values", "input") if k in spec]
        if len(modes) != 1:
            errors.append(f"constraints/{c}: baseline needs exactly one of enforce / deny_all / "
                          f"allowed_values / denied_values / input, got {modes}")
        if "input" in spec and (spec["input"] not in ("allowed_values", "denied_values") or not spec.get("example")):
            errors.append(f"constraints/{c}: input must be allowed_values or denied_values, with an example")
        for k in ("allowed_values", "denied_values"):
            if k in spec and (not spec[k] or not all(isinstance(v, str) and v for v in spec[k])):
                errors.append(f"constraints/{c}: {k} must be a non-empty list of strings")
    return errors


def render_org_policy_baseline(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One uniformly shaped record per constraint (Terraform-friendly)."""
    used = manifest_constraints(manifest)
    out = []
    for c in sorted(used):
        spec = ORG_POLICY_BASELINE[c]
        out.append({
            "constraint": c,
            "kind": "boolean" if "enforce" in spec else "list",
            "enforce": bool(spec.get("enforce", False)),
            "deny_all": bool(spec.get("deny_all", False)),
            "allowed_values": spec.get("allowed_values"),
            "denied_values": spec.get("denied_values"),
            "input": spec.get("input"),
            "example": spec.get("example"),
            "optional": bool(spec.get("optional", False)),
            "techniques": used[c],
        })
    return out


def render_terraform_detections(rules: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detections flattened for google_logging_metric and
    google_monitoring_alert_policy (same content as the Cloud Monitoring
    exports)."""
    out = []
    for r in rules:
        policy = render_alert_policy(r)
        cond = policy["conditions"][0]
        rec: Dict[str, Any] = {
            "name": r["name"],
            "technique": r["technique"],
            "display_name": policy["displayName"],
            "description": r["description"],
            "documentation": policy["documentation"]["content"],
            "severity": r["severity"],
            "purpose": r["purpose"],
            "kind": r["kind"],
            "condition_name": cond["displayName"],
            "filter": r["filter"],
            "label_extractors": cond.get("conditionMatchedLog", {}).get("labelExtractors"),
            "promql": None,
            "metric_label": None,
            "metric_label_extractor": None,
        }
        if r["kind"] == "log_threshold":
            metric = render_log_metric(r)
            label = metric["metricDescriptor"]["labels"][0]["key"]
            rec.update(promql=promql_query(r), metric_label=label,
                       metric_label_extractor=metric["labelExtractors"][label])
        out.append(rec)
    return out


def render_terraform_baseline(manifest: Dict[str, Any]) -> Dict[str, str]:
    return {
        "org-policies.json": json.dumps(render_org_policy_baseline(manifest), indent=2) + "\n",
        "detections.json": json.dumps(render_terraform_detections(detection_rules(manifest)), indent=2) + "\n",
    }


# ---------------------------------------------------------------------------
# Telemetry verification (runs the simulations)
# ---------------------------------------------------------------------------

def run_simulation(script: Path, workdir: Path, env_extra: Optional[Dict[str, str]] = None,
                   timeout: int = 120) -> Tuple[subprocess.CompletedProcess, List[Dict[str, Any]]]:
    """Run one script in simulation mode inside ``workdir``. Returns the
    completed process and the audit events it produced."""
    audit = workdir / "audit_logs.json"
    state = workdir / "state"
    state.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "SIMULATE_GCP": "true", "ORG_ID": env.get("ORG_ID") or "123456789012",
        "AUDIT_LOG_FILE": str(audit), "SIM_STATE_DIR": str(state),
        "CONTROL_RESULTS_FILE": str(workdir / "control_results.json"),
        "SIM_QUIET": "true", "TMPDIR": str(workdir),
    })
    env.update(env_extra or {})
    proc = subprocess.run(["bash", str(script)], cwd=workdir, env=env, capture_output=True,
                          text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    events = []
    if audit.exists():
        events = [json.loads(line) for line in audit.read_text().splitlines() if line.strip()]
    return proc, events


def verify_telemetry(manifest: Dict[str, Any], only: Optional[Iterable[str]] = None,
                     root: Path = ROOT) -> List[str]:
    errors: List[str] = []
    wanted = set(only) if only else None
    rules: Dict[str, List[Dict[str, Any]]] = {}
    for r in detection_rules(manifest):
        rules.setdefault(r["technique"], []).append(r)
    for tid, e in manifest["techniques"].items():
        if wanted is not None and tid not in wanted:
            continue
        with tempfile.TemporaryDirectory(prefix=f"verify-{tid}-") as tmp:
            proc, events = run_simulation(root / e["script"], Path(tmp))
        if proc.returncode != 0:
            errors.append(f"{tid}: simulation exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
            continue
        own = [ev for ev in events if ev.get("technique") == tid]
        emitted = {ev["method"] for ev in own}
        missing = [m for m in reproducible_methods(e) if m not in emitted]
        if missing:
            errors.append(f"{tid}: simulation did not emit {missing}")
        entries = simulation_log_entries(own, manifest)
        for rule in rules[tid]:
            if is_simulated(rule) and not firing_rules([rule], entries):
                errors.append(f"{tid}: detection {rule['name']} did not fire on the simulation's logs")
    return errors


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", type=Path, default=MANIFEST)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    rp = sub.add_parser("report")
    rp.add_argument("-o", "--output", type=Path)
    np_ = sub.add_parser("navigator")
    np_.add_argument("-o", "--output", type=Path)
    dp = sub.add_parser("detections")
    dp.add_argument("--format", choices=("json", "gcloud"), default="json")
    dp.add_argument("-o", "--output", type=Path)
    xp = sub.add_parser("export-detections")
    xp.add_argument("-o", "--output", type=Path, default=DETECTIONS_DIR)
    tp = sub.add_parser("terraform")
    tp.add_argument("-o", "--output", type=Path, default=TERRAFORM_BASELINE_DIR)
    vp = sub.add_parser("verify-telemetry")
    vp.add_argument("techniques", nargs="*")
    tfp = sub.add_parser("telemetry-filter")
    tfp.add_argument("technique")
    sp = sub.add_parser("scc-filter")
    sp.add_argument("technique")
    sub.add_parser("summary")
    args = ap.parse_args(argv)

    manifest = load_manifest(args.manifest)

    def emit(text: str, output: Optional[Path]) -> None:
        if output:
            output.write_text(text if text.endswith("\n") else text + "\n")
            print(f"wrote {output}", file=sys.stderr)
        else:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")

    if args.cmd == "validate":
        errors = validate(manifest, load_attack_techniques())
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        s = summarize(manifest)
        print(f"{s['total']} techniques, {s['detected']} detected, "
              f"{s['prevention_enforced']} with enforceable prevention, "
              f"{len(errors)} error(s)")
        return 1 if errors else 0
    if args.cmd == "report":
        emit(render_report(manifest), args.output)
        return 0
    if args.cmd == "navigator":
        emit(json.dumps(render_navigator(manifest), indent=2), args.output)
        return 0
    if args.cmd == "detections":
        rules = detection_rules(manifest)
        text = json.dumps(rules, indent=2) if args.format == "json" else render_detections_gcloud(rules)
        emit(text, args.output)
        return 0
    if args.cmd == "export-detections":
        written = write_detection_exports(detection_rules(manifest), args.output)
        print(f"wrote {len(written)} detection files under {args.output}", file=sys.stderr)
        return 0
    if args.cmd == "terraform":
        args.output.mkdir(parents=True, exist_ok=True)
        for name, text in render_terraform_baseline(manifest).items():
            (args.output / name).write_text(text)
        print(f"wrote Terraform baseline data under {args.output}", file=sys.stderr)
        return 0
    if args.cmd == "verify-telemetry":
        errors = verify_telemetry(manifest, args.techniques or None)
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        checked = len(args.techniques) if args.techniques else len(manifest["techniques"])
        print(f"verified telemetry for {checked - len(errors)}/{checked} technique(s)")
        return 1 if errors else 0
    if args.cmd == "telemetry-filter":
        rule = next((r for r in detection_rules(manifest)
                     if r["technique"] == args.technique and r["source"] == "telemetry"), None)
        if rule is None:
            print(f"unknown technique {args.technique}", file=sys.stderr)
            return 2
        print(rule["filter"])
        return 0
    if args.cmd == "scc-filter":
        entry = manifest["techniques"].get(args.technique)
        if entry is None:
            print(f"unknown technique {args.technique}", file=sys.stderr)
            return 2
        print(scc_filter(entry))
        return 0
    if args.cmd == "summary":
        print(json.dumps(summarize(manifest), indent=2))
        return 0
    return 2  # pragma: no cover - argparse enforces a valid sub-command


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
