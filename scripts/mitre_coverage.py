#!/usr/bin/env python3
"""MITRE ATT&CK (IaaS) coverage tooling for Google Cloud.

The coverage manifest (static/mitre/gcp-coverage-manifest.json) maps every
active ATT&CK IaaS technique to:

* prevention  - Organization Policy constraints and other preventive controls
* detection   - Security Command Center finding categories
* telemetry   - Cloud Audit Log methods (and other log sources) that record it

and to the simulation script under scripts/mappings/ that exercises it.

Sub-commands::

    validate          structural + catalog validation (non-zero exit on error)
    report            Markdown coverage matrix grouped by tactic
    navigator         MITRE ATT&CK Navigator layer (JSON)
    detections        log-based alert definitions derived from telemetry
    export-detections every detection as Cloud Monitoring alert policies,
                      Sigma, YARA-L 2.0 and Splunk saved searches
    verify-telemetry  run every simulation offline and confirm it emits the
                      telemetry the manifest promises
    scc-filter TID    SCC --filter expression for one technique (used by
                      common.sh's query_scc_findings)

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


def coverage_level(entry: Dict[str, Any]) -> str:
    """Classify a technique's coverage.

    * ``prevent+detect`` - a preventive control AND (an SCC detector or an
      audit-log signal that a log-based alert can fire on)
    * ``detect``         - detection only
    * ``prevent``        - prevention only
    * ``visibility``     - telemetry only, no alertable audit signal
    * ``none``
    """
    prevent = bool(entry.get("prevention"))
    detect = bool(entry.get("detection")) or bool(audit_methods(entry))
    if prevent and detect:
        return "prevent+detect"
    if detect:
        return "detect"
    if prevent:
        return "prevent"
    if entry.get("telemetry"):
        return "visibility"
    return "none"


def summarize(manifest: Dict[str, Any]) -> Dict[str, Any]:
    techniques = manifest["techniques"]
    levels: Dict[str, int] = {}
    by_tactic: Dict[str, Dict[str, int]] = {t: {"total": 0, "covered": 0} for t in TACTIC_ORDER}
    for entry in techniques.values():
        lvl = coverage_level(entry)
        levels[lvl] = levels.get(lvl, 0) + 1
        for tac in entry["tactics"]:
            bucket = by_tactic.setdefault(tac, {"total": 0, "covered": 0})
            bucket["total"] += 1
            if lvl in ("prevent+detect", "detect"):
                bucket["covered"] += 1
    total = len(techniques)
    covered = levels.get("prevent+detect", 0) + levels.get("detect", 0)
    return {
        "total": total,
        "covered": covered,
        "coverage_percent": round(100.0 * covered / total, 1) if total else 0.0,
        "prevent_and_detect": levels.get("prevent+detect", 0),
        "scc_detected": sum(1 for e in techniques.values() if e.get("detection")),
        "with_org_policy": sum(1 for e in techniques.values()
                               if any(p["type"] == "org_policy" for p in e.get("prevention", []))),
        "levels": levels,
        "by_tactic": by_tactic,
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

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

        prevention = entry.get("prevention", [])
        if not prevention:
            errors.append(f"{where}: no preventive control")
        for p in prevention:
            ptype = p.get("type")
            if ptype not in PREVENTION_TYPES:
                errors.append(f"{where}: unknown prevention type {ptype!r}")
            if ptype == "org_policy":
                name = p.get("constraint", "").replace("constraints/", "", 1)
                if not p.get("constraint", "").startswith("constraints/") or name not in KNOWN_CONSTRAINTS:
                    errors.append(f"{where}: unknown org policy constraint {p.get('constraint')!r}")
            elif not p.get("description"):
                errors.append(f"{where}: {ptype} prevention needs a description")

        for d in entry.get("detection", []):
            service, category = d.get("service"), d.get("category")
            if d.get("type") != "scc":
                errors.append(f"{where}: detection type must be 'scc', got {d.get('type')!r}")
            elif service not in KNOWN_SCC:
                errors.append(f"{where}: unknown SCC service {service!r}")
            elif category not in KNOWN_SCC[service]:
                errors.append(f"{where}: unknown {service} category {category!r}")

        telemetry = entry.get("telemetry", [])
        if not telemetry:
            errors.append(f"{where}: no telemetry source")
        for tel in telemetry:
            log = tel.get("log")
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
        if coverage_level(entry) not in ("prevent+detect", "detect"):
            errors.append(f"{where}: coverage level {coverage_level(entry)!r} is below 'detect'")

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
    cats = [d["category"] for d in entry.get("detection", [])]
    return " OR ".join('category="{}"'.format(c.replace('"', '\\"')) for c in cats)


def render_report(manifest: Dict[str, Any]) -> str:
    s = summarize(manifest)
    lines = [
        "# GCP Coverage of the MITRE ATT&CK IaaS Matrix",
        "",
        "Generated by `scripts/mitre_coverage.py report` from",
        "`static/mitre/gcp-coverage-manifest.json`. Do not edit by hand.",
        "",
        f"* ATT&CK: {manifest['attack']['domain']} v{manifest['attack']['version']} ({manifest['attack']['platform']})",
        f"* Active techniques: **{s['total']}**",
        f"* Detected (SCC finding or alertable audit log): **{s['covered']} / {s['total']} ({s['coverage_percent']}%)**",
        f"* Prevent **and** detect: **{s['prevent_and_detect']}**",
        f"* With a built-in Security Command Center detector: **{s['scc_detected']}**",
        f"* With an Organization Policy preventive control: **{s['with_org_policy']}**",
        "",
        "| Tactic | Techniques | Detected |",
        "|---|---:|---:|",
    ]
    for tac in TACTIC_ORDER:
        b = s["by_tactic"].get(tac, {"total": 0, "covered": 0})
        lines.append(f"| {tac} | {b['total']} | {b['covered']} |")
    lines.append("")
    for tac in TACTIC_ORDER:
        rows = [(tid, e) for tid, e in manifest["techniques"].items() if tac in e["tactics"]]
        if not rows:
            continue
        lines += [f"## {tac}", "", "| ID | Technique | Prevention | Detection (SCC) | Audit telemetry | Simulation |",
                  "|---|---|---|---|---|---|"]
        for tid, e in sorted(rows, key=lambda r: tid_sort_key(r[0])):
            prev = "<br>".join(
                f"`{p['constraint']}`" if p["type"] == "org_policy" else f"{p['type']}: {p['description']}"
                for p in e["prevention"])
            det = "<br>".join(f"{d['category']} ({_abbr(d['service'])})" for d in e["detection"]) or "log-based alert"
            tel = "<br>".join(f"`{m}`" for m in audit_methods(e))
            script = e["script"]
            lines.append(f"| {tid} | {e['name']} | {prev} | {det} | {tel} | [{Path(script).name}](../../{script}) |")
        lines.append("")
    if manifest.get("deprecated"):
        lines += ["## Revoked / deprecated techniques", "", "| ID | Replaced by | Legacy script |", "|---|---|---|"]
        for tid, info in sorted(manifest["deprecated"].items(), key=lambda kv: tid_sort_key(kv[0])):
            lines.append(f"| {tid} | {info['replaced_by'] or '(deprecated, no replacement)'} | `{info['script']}` |")
        lines.append("")
    return "\n".join(lines)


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
            "Detect: " + ", ".join(d["category"] for d in e["detection"]) if e["detection"] else "",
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
    """One log-based alert per technique, matching its audit telemetry."""
    rules = []
    for tid, e in sorted(manifest["techniques"].items(), key=lambda kv: tid_sort_key(kv[0])):
        clauses = []
        for t in e["telemetry"]:
            if t.get("method"):
                clauses.append(f'(logName:"{TELEMETRY_LOGS[t["log"]]}" AND protoPayload.methodName="{t["method"]}")')
        rules.append({
            "technique": tid,
            "name": f"mitre_{tid.replace('.', '_').lower()}",
            "title": f"{tid} {e['name']}",
            "description": f"MITRE ATT&CK {tid} {e['name']} ({', '.join(e['tactics'])})",
            "tactics": list(e["tactics"]),
            "severity": severity(e),
            "filter": " OR ".join(clauses),
        })
    return rules


def render_detections_gcloud(rules: Sequence[Dict[str, Any]]) -> str:
    out = ["#!/usr/bin/env bash",
           "# Generated by scripts/mitre_coverage.py detections --format gcloud",
           "# Creates one log-based metric per MITRE ATT&CK technique. To page on",
           "# them, deploy the matching alert policies with",
           "# scripts/deploy_alert_policies.sh.",
           "set -euo pipefail",
           'PROJECT_ID="${PROJECT_ID:?set PROJECT_ID}"', ""]
    for r in rules:
        flt = r["filter"].replace("'", "'\\''")
        out.append(f"gcloud logging metrics create {r['name']} --project=\"${{PROJECT_ID}}\" \\")
        out.append(f"    --description='{r['description']}' \\")
        out.append(f"    --log-filter='{flt}'")
    return "\n".join(out) + "\n"


# -- Exports for alerting and other SIEMs ------------------------------------

def _rule_doc(rule: Dict[str, Any]) -> str:
    return (f"**MITRE ATT&CK [{rule['technique']}]({attack_url(rule['technique'])})**: {rule['title']}\n\n"
            f"Tactics: {', '.join(rule['tactics'])}.\n\n"
            f"Generated by gcp-mitre-attack from `static/mitre/gcp-coverage-manifest.json`. "
            f"Matching log filter:\n\n```\n{rule['filter']}\n```")


def render_alert_policy(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Cloud Monitoring log-based alert policy (AlertPolicy JSON, as
    accepted by ``gcloud alpha monitoring policies create --policy-from-file``)."""
    return {
        "displayName": f"MITRE ATT&CK {rule['title']}",
        "documentation": {"content": _rule_doc(rule), "mimeType": "text/markdown"},
        "userLabels": {"managed_by": "gcp-mitre-attack", "mitre_technique": rule["name"]},
        "conditions": [{
            "displayName": f"{rule['technique']} audit log match",
            "conditionMatchedLog": {
                "filter": rule["filter"],
                "labelExtractors": {
                    "principal": "EXTRACT(protoPayload.authenticationInfo.principalEmail)",
                    "method": "EXTRACT(protoPayload.methodName)",
                    "resource": "EXTRACT(protoPayload.resourceName)",
                },
            },
        }],
        "combiner": "OR",
        # Log-based alerts require a notification rate limit.
        "alertStrategy": {"notificationRateLimit": {"period": "300s"}, "autoClose": "1800s"},
        "severity": rule["severity"],
        "enabled": True,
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


def render_sigma(rule: Dict[str, Any]) -> str:
    detection = logging_filter.to_sigma(logging_filter.parse(rule["filter"]))
    doc = {
        "title": f"GCP {rule['title']}",
        "id": str(uuid.uuid5(RULE_UUID_NAMESPACE, rule["name"])),
        "status": "experimental",
        "description": f"Detects Cloud Audit Log activity for {rule['description']}.",
        "references": [attack_url(rule["technique"])],
        "author": RULE_AUTHOR,
        "date": "@@DATE@@",
        "tags": [f"attack.{t}" for t in rule["tactics"]] + [f"attack.{rule['technique'].lower()}"],
        "logsource": {"product": "gcp", "service": "gcp.audit"},
        "detection": detection,
        "falsepositives": ["Legitimate administrative activity; tune by principal, project or resource."],
        "level": SIGMA_LEVEL[rule["severity"]],
    }
    text = "\n".join(_yaml(doc)) + "\n"
    return text.replace('"@@DATE@@"', SIGMA_DATE)


def render_yaral(rule: Dict[str, Any]) -> str:
    events = logging_filter.to_yaral(logging_filter.parse(rule["filter"]))
    meta = [
        ("author", RULE_AUTHOR),
        ("description", rule["description"]),
        ("reference", attack_url(rule["technique"])),
        ("mitre_attack_tactic", ", ".join(rule["tactics"])),
        ("mitre_attack_technique", rule["technique"]),
        ("severity", YARAL_SEVERITY[rule["severity"]]),
        ("source", "static/mitre/gcp-coverage-manifest.json"),
    ]
    lines = [f"rule {rule['name']} {{", "  meta:"]
    lines += [f"    {k} = {json.dumps(v)}" for k, v in meta]
    lines += ["", "  events:", f"    {events}", "", "  condition:", "    $e", "}"]
    return "\n".join(lines) + "\n"


def render_splunk(rules: Sequence[Dict[str, Any]]) -> str:
    out = ["# Generated by scripts/mitre_coverage.py export-detections. Do not edit by hand.",
           "# Splunk saved searches (savedsearches.conf) for the MITRE ATT&CK IaaS detections.",
           "# Assumes Google Cloud logs arrive through the Splunk Add-on for Google Cloud",
           '# Platform Pub/Sub input (sourcetype="google:gcp:pubsub:message", LogEntry under data.*).',
           ""]
    for r in rules:
        where = logging_filter.to_splunk(logging_filter.parse(r["filter"]))
        out += [
            f"[MITRE ATT&CK {r['title']}]",
            f"description = {r['description']}. {attack_url(r['technique'])}",
            f'search = sourcetype="google:gcp:pubsub:message" | where {where} '
            f'| eval mitre_technique="{r["technique"]}" '
            "| table _time mitre_technique data.protoPayload.authenticationInfo.principalEmail "
            "data.protoPayload.methodName data.protoPayload.resourceName",
            "cron_schedule = */15 * * * *",
            "dispatch.earliest_time = -15m",
            "dispatch.latest_time = now",
            "enableSched = 1",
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
        files[f"cloud-monitoring/{r['name']}.json"] = json.dumps(render_alert_policy(r), indent=2) + "\n"
        files[f"sigma/{r['name']}.yml"] = render_sigma(r)
        files[f"yara-l/{r['name']}.yaral"] = render_yaral(r)
    files["splunk/savedsearches.conf"] = render_splunk(rules)
    return files


EXPORT_SUBDIRS = ("cloud-monitoring", "sigma", "yara-l", "splunk")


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
    """Simulator audit events as Cloud Logging LogEntries, each written to
    the audit log (Admin Activity / Data Access) the manifest says its
    method lands in."""
    logs = method_log_ids(manifest)
    return [gcp_simulator.to_log_entry(ev, logs.get(ev.get("method", ""), gcp_simulator.AUDIT_LOG_ACTIVITY))
            for ev in events]


def firing_rules(rules: Sequence[Dict[str, Any]], entries: Sequence[Dict[str, Any]]) -> List[str]:
    """Names of the rules whose filter matches at least one entry."""
    out = []
    for r in rules:
        ast = logging_filter.parse(r["filter"])
        if any(logging_filter.evaluate(ast, e) for e in entries):
            out.append(r["name"])
    return out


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
    rules = {r["technique"]: r for r in detection_rules(manifest)}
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
        missing = [m for m in audit_methods(e) if m not in emitted]
        if missing:
            errors.append(f"{tid}: simulation did not emit {missing}")
        rule = rules[tid]
        if not firing_rules([rule], simulation_log_entries(own, manifest)):
            errors.append(f"{tid}: detection {rule['name']} did not fire on the simulation's audit logs")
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
    vp = sub.add_parser("verify-telemetry")
    vp.add_argument("techniques", nargs="*")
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
        print(f"{s['total']} techniques, {s['covered']} detected ({s['coverage_percent']}%), "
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
    if args.cmd == "verify-telemetry":
        errors = verify_telemetry(manifest, args.techniques or None)
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        checked = len(args.techniques) if args.techniques else len(manifest["techniques"])
        print(f"verified telemetry for {checked - len(errors)}/{checked} technique(s)")
        return 1 if errors else 0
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
