#!/usr/bin/env python3
"""Stateful offline simulator for the gcloud / gsutil / helper CLIs.

common.sh routes every ``run_gcloud`` / ``run_gsutil`` / ``run_cmd`` call
here when ``SIMULATE_GCP=true``. The simulator:

* writes a Cloud-Audit-Log-shaped JSON line for every call (the
  telemetry the real API would have produced), attributed to the MITRE
  technique being exercised;
* keeps a small resource model on disk (``SIM_STATE_DIR``) so that a
  script's *validation* phase observes the effects of its *setup* and
  *execution* phases (an instance that was stopped reports TERMINATED,
  a deleted service account disappears from ``list``, an uploaded object
  can be downloaded again, and so on);
* enforces a subset of Organization Policy constraints and VPC Service
  Controls, so "secure" scenarios really do block attacks that succeed
  against the "default" project;
* answers ``logging read`` from the simulated audit log, so telemetry
  validation queries return the events the simulation generated.

Nothing here ever touches the network. Only the Python standard library
is used.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SIM_ACCOUNT_DEFAULT = "mitre-simulator@example.com"
SIM_PROJECT_NUMBER_DEFAULT = "1234567890"
SIM_EXTERNAL_IP_DEFAULT = "203.0.113.10"  # RFC 5737 TEST-NET-3
SIM_INTERNAL_IP_DEFAULT = "10.128.0.2"
SIM_ORG_ID_DEFAULT = "123456789012"

# Verbs that end the command-group path, e.g. ``compute instances create``.
VERBS = {
    "create", "delete", "describe", "list", "update", "patch", "get",
    "add-metadata", "remove-metadata", "stop", "start", "reset", "suspend",
    "resume", "add-iam-policy-binding", "remove-iam-policy-binding",
    "get-iam-policy", "set-iam-policy", "set-policy", "reset-policy",
    "create-oidc", "create-saml", "move", "enable", "disable", "deploy",
    "set-machine-type", "set-service-account", "add-access-config",
    "delete-access-config", "snapshot", "pull", "publish", "read", "write",
    "access", "add", "get-value", "set", "activate-service-account",
    "print-access-token", "print-identity-token", "ssh", "scp",
    "get-serial-port-output", "connect-to-serial-port", "undelete",
    "disable-key", "enable-key", "call", "execute", "submit", "run",
    "attach-disk", "detach-disk", "set-labels", "add-labels",
    "remove-labels", "add-tags", "remove-tags", "export", "import",
    "copy", "tail", "revoke", "login", "upload", "ch",
    "enable-enforce", "disable-enforce", "allow", "deny",
}

# Flags that never take a separate value argument.
BOOLEAN_FLAGS = {
    "--quiet", "-q", "--no-address", "--auto-ack", "--recursive", "-r",
    "-R", "-f", "-m", "--async", "--no-user-output-enabled",
    "--allow-unauthenticated", "--no-allow-unauthenticated",
    "--shielded-secure-boot", "--no-shielded-secure-boot",
    "--shielded-vtpm", "--shielded-integrity-monitoring",
    "--include-email", "--nat-all-subnet-ip-ranges",
    "--auto-allocate-nat-external-ips", "--force", "--verbosity=debug",
    "--use_legacy_sql=false", "--no-restart-on-failure", "--preemptible",
    "--keep-disks=all", "--delete-disks=all", "--help", "--dry-run",
    "--uniform-bucket-level-access", "--no-uniform-bucket-level-access",
    "--public-access-prevention", "--enable-oslogin", "--strict",
    "--no-enable-oslogin", "--overwrite", "--disabled", "--enabled",
    "--clear-labels", "--all", "--recursive-delete", "--no-serial-port-logging",
}

# Organization Policy constraints the simulator enforces.
ENFORCED_CONSTRAINTS = (
    "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload",
    "iam.disableServiceAccountCreation",
    "compute.vmExternalIpAccess",
    "gcp.resourceLocations",
    "compute.restrictCloudNATUsage",
    "storage.publicAccessPrevention",
    "iam.allowedPolicyMemberDomains",
    "compute.requireOsLogin",
    "compute.disableSerialPortAccess",
    "compute.skipDefaultNetworkCreation",
    "compute.vmCanIpForward",
    "compute.disableGuestAttributesAccess",
    "iam.workloadIdentityPoolProviders",
    "compute.trustedImageProjects",
    "cloudfunctions.allowedIngressSettings",
    "run.allowedIngress",
    "compute.restrictProtocolForwardingCreationForTypes",
)

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")

# (command-substring, Cloud Audit Log methodName). First match wins, so
# more specific entries come first.
AUDIT_METHODS: Tuple[Tuple[str, str], ...] = (
    ("compute instances create", "v1.compute.instances.insert"),
    ("compute instances delete", "v1.compute.instances.delete"),
    ("compute instances stop", "v1.compute.instances.stop"),
    ("compute instances start", "v1.compute.instances.start"),
    ("compute instances reset", "v1.compute.instances.reset"),
    ("compute instances add-metadata", "v1.compute.instances.setMetadata"),
    ("compute instances remove-metadata", "v1.compute.instances.setMetadata"),
    ("compute instances set-service-account", "v1.compute.instances.setServiceAccount"),
    ("compute instances set-machine-type", "v1.compute.instances.setMachineType"),
    ("compute instances attach-disk", "v1.compute.instances.attachDisk"),
    ("compute instances get-serial-port-output", "v1.compute.instances.getSerialPortOutput"),
    ("compute instances describe", "v1.compute.instances.get"),
    ("compute instances list", "v1.compute.instances.list"),
    ("compute project-info add-metadata", "v1.compute.projects.setCommonInstanceMetadata"),
    ("compute project-info remove-metadata", "v1.compute.projects.setCommonInstanceMetadata"),
    ("compute disks snapshot", "v1.compute.disks.createSnapshot"),
    ("compute snapshots create", "v1.compute.snapshots.insert"),
    ("compute snapshots delete", "v1.compute.snapshots.delete"),
    ("compute disks create", "v1.compute.disks.insert"),
    ("compute disks delete", "v1.compute.disks.delete"),
    ("compute images create", "v1.compute.images.insert"),
    ("compute images delete", "v1.compute.images.delete"),
    ("compute firewall-rules create", "v1.compute.firewalls.insert"),
    ("compute firewall-rules update", "v1.compute.firewalls.patch"),
    ("compute firewall-rules delete", "v1.compute.firewalls.delete"),
    ("compute packet-mirrorings create", "v1.compute.packetMirrorings.insert"),
    ("compute networks create", "v1.compute.networks.insert"),
    ("compute routers nats create", "v1.compute.routers.patch"),
    ("compute routers create", "v1.compute.routers.insert"),
    ("compute ssh", "v1.compute.instances.get"),
    ("iam service-accounts keys create", "google.iam.admin.v1.CreateServiceAccountKey"),
    ("iam service-accounts keys upload", "google.iam.admin.v1.UploadServiceAccountKey"),
    ("iam service-accounts keys delete", "google.iam.admin.v1.DeleteServiceAccountKey"),
    ("iam service-accounts create", "google.iam.admin.v1.CreateServiceAccount"),
    ("iam service-accounts delete", "google.iam.admin.v1.DeleteServiceAccount"),
    ("iam service-accounts disable", "google.iam.admin.v1.DisableServiceAccount"),
    ("iam service-accounts add-iam-policy-binding", "google.iam.admin.v1.SetIAMPolicy"),
    ("iam service-accounts get-iam-policy", "google.iam.admin.v1.GetIAMPolicy"),
    ("iam roles create", "google.iam.admin.v1.CreateRole"),
    ("iam roles update", "google.iam.admin.v1.UpdateRole"),
    ("iam workload-identity-pools providers create", "google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider"),
    ("iam workload-identity-pools create", "google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPool"),
    ("auth print-identity-token", "GenerateIdToken"),
    ("auth print-access-token", "GenerateAccessToken"),
    ("projects add-iam-policy-binding", "SetIamPolicy"),
    ("projects remove-iam-policy-binding", "SetIamPolicy"),
    ("projects set-iam-policy", "SetIamPolicy"),
    ("projects get-iam-policy", "GetIamPolicy"),
    ("projects move", "MoveProject"),
    ("organizations add-iam-policy-binding", "SetIamPolicy"),
    ("logging read", "google.logging.v2.LoggingServiceV2.ListLogEntries"),
    ("asset feeds delete", "google.cloud.asset.v1.AssetService.DeleteFeed"),
    ("asset feeds update", "google.cloud.asset.v1.AssetService.UpdateFeed"),
    ("asset feeds create", "google.cloud.asset.v1.AssetService.CreateFeed"),
    ("logging sinks delete", "google.logging.v2.ConfigServiceV2.DeleteSink"),
    ("logging sinks update", "google.logging.v2.ConfigServiceV2.UpdateSink"),
    ("logging sinks create", "google.logging.v2.ConfigServiceV2.CreateSink"),
    ("logging buckets update", "google.logging.v2.ConfigServiceV2.UpdateBucket"),
    ("logging logs delete", "google.logging.v2.LoggingServiceV2.DeleteLog"),
    ("storage buckets create", "storage.buckets.create"),
    ("storage buckets delete", "storage.buckets.delete"),
    ("storage buckets update", "storage.buckets.update"),
    ("storage buckets add-iam-policy-binding", "storage.setIamPermissions"),
    ("storage buckets describe", "storage.buckets.get"),
    ("storage buckets list", "storage.buckets.list"),
    ("storage cp", "storage.objects.create"),
    ("storage mv", "storage.objects.create"),
    ("storage cat", "storage.objects.get"),
    ("storage ls", "storage.objects.list"),
    ("storage rm", "storage.objects.delete"),
    ("secrets versions access", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"),
    ("secrets versions add", "google.cloud.secretmanager.v1.SecretManagerService.AddSecretVersion"),
    ("secrets create", "google.cloud.secretmanager.v1.SecretManagerService.CreateSecret"),
    ("secrets delete", "google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret"),
    ("secrets list", "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets"),
    ("org-policies set-policy", "google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy"),
    ("org-policies reset", "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy"),
    ("org-policies delete", "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy"),
    ("org-policies describe", "google.cloud.orgpolicy.v2.OrgPolicy.GetEffectivePolicy"),
    ("org-policies enable-enforce", "SetOrgPolicy"),
    ("org-policies disable-enforce", "SetOrgPolicy"),
    ("organizations list", "SearchOrganizations"),
    ("scc findings list", "google.cloud.securitycenter.v2.SecurityCenter.ListFindings"),
    ("resource-manager folders create", "CreateFolder"),
    ("resource-manager folders delete", "DeleteFolder"),
    ("resource-manager folders move", "MoveFolder"),
    ("functions deploy", "google.cloud.functions.v2.FunctionService.CreateFunction"),
    ("functions delete", "google.cloud.functions.v2.FunctionService.DeleteFunction"),
    ("run deploy", "google.cloud.run.v2.Services.CreateService"),
    ("run services delete", "google.cloud.run.v2.Services.DeleteService"),
    ("run jobs", "google.cloud.run.v2.Jobs.RunJob"),
    ("services disable", "google.api.serviceusage.v1.ServiceUsage.DisableService"),
    ("services enable", "google.api.serviceusage.v1.ServiceUsage.EnableService"),
    ("pubsub topics create", "google.pubsub.v1.Publisher.CreateTopic"),
    ("pubsub subscriptions create", "google.pubsub.v1.Subscriber.CreateSubscription"),
    ("pubsub subscriptions pull", "google.pubsub.v1.Subscriber.Pull"),
    ("kms keys create", "CreateCryptoKey"),
    ("kms keys versions destroy", "DestroyCryptoKeyVersion"),
    ("kms encrypt", "Encrypt"),
    ("access-context-manager perimeters create", "google.identity.accesscontextmanager.v1.AccessContextManager.CreateServicePerimeter"),
    ("access-context-manager perimeters delete", "google.identity.accesscontextmanager.v1.AccessContextManager.DeleteServicePerimeter"),
    ("sql instances create", "cloudsql.instances.create"),
    ("sql instances patch", "cloudsql.instances.update"),
    ("container clusters create", "google.container.v1.ClusterManager.CreateCluster"),
    ("asset search-all-resources", "google.cloud.asset.v1.AssetService.SearchAllResources"),
    ("asset search-all-iam-policies", "google.cloud.asset.v1.AssetService.SearchAllIamPolicies"),
    ("compute packet-mirrorings delete", "v1.compute.packetMirrorings.delete"),
    ("compute forwarding-rules create", "v1.compute.forwardingRules.insert"),
    ("compute backend-services create", "v1.compute.regionBackendServices.insert"),
    ("compute security-policies rules", "v1.compute.securityPolicies.patchRule"),
    ("compute security-policies delete", "v1.compute.securityPolicies.delete"),
    ("compute instances get-guest-attributes", "v1.compute.instances.getGuestAttributes"),
    ("compute os-config", "google.cloud.osconfig.v1.OsConfigService"),
    ("artifacts repositories create", "google.devtools.artifactregistry.v1.ArtifactRegistry.CreateRepository"),
    ("artifacts repositories delete", "google.devtools.artifactregistry.v1.ArtifactRegistry.DeleteRepository"),
    ("artifacts repositories describe", "google.devtools.artifactregistry.v1.ArtifactRegistry.GetRepository"),
    ("artifacts repositories list", "google.devtools.artifactregistry.v1.ArtifactRegistry.ListRepositories"),
    ("artifacts packages list", "google.devtools.artifactregistry.v1.ArtifactRegistry.ListPackages"),
    ("artifacts docker images list", "google.devtools.artifactregistry.v1.ArtifactRegistry.ListDockerImages"),
    ("services list", "google.api.serviceusage.v1.ServiceUsage.ListServices"),
    ("org-policies list", "google.cloud.orgpolicy.v2.OrgPolicy.ListPolicies"),
    ("functions list", "google.cloud.functions.v2.FunctionService.ListFunctions"),
    ("access-context-manager perimeters update", "google.identity.accesscontextmanager.v1.AccessContextManager.UpdateServicePerimeter"),
    ("access-context-manager perimeters list", "google.identity.accesscontextmanager.v1.AccessContextManager.ListServicePerimeters"),
    ("access-context-manager levels create", "google.identity.accesscontextmanager.v1.AccessContextManager.CreateAccessLevel"),
    ("access-context-manager levels update", "google.identity.accesscontextmanager.v1.AccessContextManager.UpdateAccessLevel"),
    ("access-context-manager levels list", "google.identity.accesscontextmanager.v1.AccessContextManager.ListAccessLevels"),
    ("access-context-manager policies list", "google.identity.accesscontextmanager.v1.AccessContextManager.ListAccessPolicies"),
    ("iam service-accounts list", "google.iam.admin.v1.ListServiceAccounts"),
    ("iam service-accounts keys list", "google.iam.admin.v1.ListServiceAccountKeys"),
    ("iam roles list", "google.iam.admin.v1.ListRoles"),
    ("iam roles describe", "google.iam.admin.v1.GetRole"),
    ("identity groups", "google.apps.cloudidentity.groups.v1.GroupsService"),
    ("compute networks list", "v1.compute.networks.list"),
    ("compute firewall-rules list", "v1.compute.firewalls.list"),
    ("compute disks list", "v1.compute.disks.list"),
    ("compute zones list", "v1.compute.zones.list"),
    ("compute regions list", "v1.compute.regions.list"),
    ("compute project-info describe", "v1.compute.projects.get"),
    ("compute images list", "v1.compute.images.list"),
    ("compute snapshots list", "v1.compute.snapshots.list"),
    ("sql instances list", "cloudsql.instances.list"),
    ("container clusters list", "google.container.v1.ClusterManager.ListClusters"),
    ("logging sinks list", "google.logging.v2.ConfigServiceV2.ListSinks"),
    ("logging logs list", "google.logging.v2.LoggingServiceV2.ListLogs"),
    ("projects list", "ListProjects"),
    ("resource-manager folders list", "ListFolders"),
    ("bq", "google.cloud.bigquery.v2.JobService.InsertJob"),
)

GSUTIL_METHODS = {
    "mb": "storage.buckets.create",
    "rb": "storage.buckets.delete",
    "cp": "storage.objects.create",
    "mv": "storage.objects.create",
    "rsync": "storage.objects.create",
    "cat": "storage.objects.get",
    "ls": "storage.objects.list",
    "rm": "storage.objects.delete",
    "iam": "storage.setIamPermissions",
    "acl": "storage.setIamPermissions",
    "lifecycle": "storage.buckets.update",
    "versioning": "storage.buckets.update",
    "notification": "storage.notifications.insert",
    "kms": "storage.buckets.update",
    "retention": "storage.buckets.update",
}

TOOL_METHODS = {
    "bq": "google.cloud.bigquery.v2.JobService.InsertJob",
    "curl": "http.request",
    "ssh": "ssh.session",
    "scp": "ssh.copy",
    "nmap": "network.scan",
    "nc": "network.connect",
    "kubectl": "io.k8s.core.v1",
}


# Google API endpoints reached directly with curl -> audit methodName.
CURL_METHODS: Tuple[Tuple[str, str], ...] = (
    ("identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode",
     "google.cloud.identitytoolkit.v1.AuthenticationService.SendVerificationCode"),
    ("identitytoolkit.googleapis.com", "google.cloud.identitytoolkit.v1.AuthenticationService.SignInWithPassword"),
    ("storage.googleapis.com/storage/v1/b", "storage.buckets.list"),
    ("compute.googleapis.com/compute/v1/projects", "v1.compute.zones.list"),
    ("cloudresourcemanager.googleapis.com", "GetProject"),
    ("iamcredentials.googleapis.com", "GenerateAccessToken"),
    ("metadata.google.internal", "metadata.server.request"),
    ("169.254.169.254", "metadata.server.request"),
)


class SimError(Exception):
    """A simulated API error. ``code`` mirrors gcloud's exit status."""

    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------

def _env(name: str, default: str) -> str:
    value = os.environ.get(name, "")
    return value if value else default


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

AUDIT_LOG_ACTIVITY = "cloudaudit.googleapis.com%2Factivity"


GUEST_EXEC_METHOD = "guest.auditd.execve"
GUEST_EXEC_LOG = "auditd"


def to_log_entry(ev: Dict[str, Any], log_id: str = AUDIT_LOG_ACTIVITY,
                 default_project: str = "mitre-secure") -> Dict[str, Any]:
    """Render one simulator audit event as a Cloud Logging LogEntry, the
    shape real detections (log filters) are evaluated against. Guest
    process executions become Ops Agent auditd entries."""
    ok = ev.get("status", "").startswith("SUCCESS")
    project = ev.get("project") or default_project
    if ev.get("tool") == "guest":
        return {
            "timestamp": ev.get("timestamp"),
            "logName": f"projects/{project}/logs/{GUEST_EXEC_LOG}",
            "resource": {"type": "gce_instance",
                         "labels": {"instance_id": ev.get("resource", "").rsplit("/", 1)[-1]}},
            "textPayload": 'type=EXECVE msg=audit(0.000:1): proctitle="{}"'.format(
                ev.get("command", "").replace('"', "'")),
        }
    return {
        "timestamp": ev.get("timestamp"),
        "logName": f"projects/{project}/logs/{log_id}",
        "protoPayload": {
            "methodName": ev.get("method"),
            "resourceName": ev.get("resource") or ev.get("command", "").split(" ")[-1],
            "authenticationInfo": {"principalEmail": ev.get("principal")},
            "status": {} if ok else {"code": 7, "message": ev.get("status")},
        },
    }


class ParsedCommand:
    """A gcloud-style invocation split into group path, verb, positionals
    and flags. ``flags`` maps the flag name (without leading dashes) to the
    *last* value given; repeated flags are kept in ``flag_list``."""

    def __init__(self, args: Sequence[str]):
        self.args = list(args)
        self.positionals: List[str] = []
        self.flags: Dict[str, str] = {}
        self.flag_list: List[Tuple[str, str]] = []
        i = 0
        while i < len(self.args):
            tok = self.args[i]
            if tok == "--":
                self.positionals.extend(self.args[i + 1:])
                break
            if tok.startswith("-") and len(tok) > 1:
                if "=" in tok:
                    name, value = tok.split("=", 1)
                elif (
                    tok not in BOOLEAN_FLAGS
                    and not tok.startswith("--no-")
                    and i + 1 < len(self.args)
                    and not self.args[i + 1].startswith("-")
                ):
                    name, value = tok, self.args[i + 1]
                    i += 1
                else:
                    name, value = tok, "true"
                key = name.lstrip("-")
                self.flags[key] = value
                self.flag_list.append((key, value))
            else:
                self.positionals.append(tok)
            i += 1

        self.group: List[str] = []
        self.verb: Optional[str] = None
        self.operands: List[str] = []
        for idx, tok in enumerate(self.positionals):
            if tok in VERBS and self.group:
                self.verb = tok
                self.operands = self.positionals[idx + 1:]
                break
            if tok in ("alpha", "beta"):
                continue
            self.group.append(tok)

    @property
    def kind(self) -> str:
        return " ".join(self.group)

    @property
    def name(self) -> Optional[str]:
        return self.operands[0] if self.operands else None

    def flag(self, *names: str) -> Optional[str]:
        for n in names:
            if n in self.flags:
                return self.flags[n]
        return None

    def flag_values(self, name: str) -> List[str]:
        return [v for k, v in self.flag_list if k == name]


# ---------------------------------------------------------------------------
# Persistent state
# ---------------------------------------------------------------------------

class State:
    """JSON-file backed resource model shared by every call in a run."""

    def __init__(self, directory: Optional[str]):
        self.path: Optional[Path] = None
        self.data: Dict[str, Any] = {}
        if directory:
            self.path = Path(directory) / "state.json"
            if self.path.exists():
                try:
                    self.data = json.loads(self.path.read_text())
                except (OSError, ValueError):
                    self.data = {}
        for key, empty in (
            ("resources", {}), ("deleted", {}), ("iam", {}),
            ("org_policies", {}), ("objects", {}), ("perimeters", []),
            ("notifications", {}), ("events", []), ("metadata", {}),
        ):
            self.data.setdefault(key, empty)

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True))
        tmp.replace(self.path)

    # -- resources ---------------------------------------------------------
    def resources(self, kind: str) -> Dict[str, Dict[str, Any]]:
        return self.data["resources"].setdefault(kind, {})

    def deleted(self, kind: str) -> List[str]:
        return self.data["deleted"].setdefault(kind, [])

    # -- IAM ---------------------------------------------------------------
    def policy(self, resource: str) -> List[Dict[str, Any]]:
        return self.data["iam"].setdefault(resource, [])

    def add_binding(self, resource: str, role: str, member: str,
                    condition: Optional[str]) -> None:
        bindings = self.policy(resource)
        cond = None if condition in (None, "", "None") else condition
        for b in bindings:
            if b["role"] == role and b.get("condition") == cond:
                if member not in b["members"]:
                    b["members"].append(member)
                return
        entry: Dict[str, Any] = {"role": role, "members": [member]}
        if cond is not None:
            entry["condition"] = _parse_condition(cond)
        bindings.append(entry)

    def remove_binding(self, resource: str, role: str, member: str) -> None:
        bindings = self.policy(resource)
        for b in bindings:
            if b["role"] == role and member in b["members"]:
                b["members"].remove(member)
        self.data["iam"][resource] = [b for b in bindings if b["members"]]


def _parse_condition(cond: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in re.split(r",(?=\s*(?:expression|title|description)=)", cond):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out or {"expression": cond}


# ---------------------------------------------------------------------------
# Output rendering
# ---------------------------------------------------------------------------

def _split_format(fmt: Optional[str]) -> Tuple[str, List[str]]:
    """``value(a, b.c)`` -> ("value", ["a", "b.c"])."""
    if not fmt:
        return "", []
    m = re.match(r"^\s*([a-z]+)\s*(?:\((.*)\))?\s*$", fmt, re.S)
    if not m:
        return fmt, []
    kind, inner = m.group(1), m.group(2) or ""
    fields: List[str] = []
    depth, cur = 0, ""
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            fields.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        fields.append(cur.strip())
    # Drop column labels / transforms: ``name:label=NAME`` -> ``name``.
    fields = [re.split(r":(?![^(]*\))", f)[0].strip() for f in fields]
    return kind, fields


def _lookup(obj: Any, path: str) -> Any:
    """Resolve a gcloud projection such as ``networkInterfaces[0].networkIP``,
    ``disks[0].source.basename()`` or ``metadata.items.ssh-keys``."""
    basename = False
    if path.endswith(".basename()"):
        basename = True
        path = path[: -len(".basename()")]
    cur = obj
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path):
        if cur is None:
            return None
        if part.startswith("["):
            idx = int(part[1:-1])
            cur = cur[idx] if isinstance(cur, list) and len(cur) > idx else None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            # metadata.items.KEY: look up a key/value list by key.
            match = [i for i in cur if isinstance(i, dict) and i.get("key") == part]
            cur = match[0].get("value") if match else None
        else:
            return None
    if basename and isinstance(cur, str):
        cur = cur.rstrip("/").rsplit("/", 1)[-1]
    return cur


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    return str(value)


def _to_yaml(obj: Any, indent: int = 0) -> str:
    pad = "  " * indent
    lines: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.append(_to_yaml(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                body = _to_yaml(item, indent + 1).lstrip()
                lines.append(f"{pad}- {body}")
            else:
                lines.append(f"{pad}- {_scalar(item)}")
    else:
        lines.append(f"{pad}{_scalar(obj)}")
    return "\n".join(lines)


def render(items: List[Dict[str, Any]], fmt: Optional[str], single: bool) -> str:
    kind, fields = _split_format(fmt)
    if kind in ("value", "get", "csv", "table"):
        rows = []
        if kind == "table" and fields:
            rows.append("  ".join(f.upper() for f in fields))
        for item in items:
            vals = [_scalar(_lookup(item, f)) for f in fields] if fields else [_scalar(item)]
            sep = "," if kind == "csv" else ("  " if kind == "table" else "\t")
            rows.append(sep.join(vals))
        return "\n".join(rows)
    if kind == "json":
        if fields:
            items = [_project(i, fields) for i in items]
        payload: Any = items[0] if single and items else items
        return json.dumps(payload, indent=2)
    if kind == "none":
        return ""
    if fields:
        items = [_project(i, fields) for i in items]
    return "\n---\n".join(_to_yaml(i) for i in items)


def _project(item: Dict[str, Any], fields: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for f in fields:
        top = re.split(r"[.\[]", f, maxsplit=1)[0]
        if top in item:
            out[top] = item[top]
    return out


# ---------------------------------------------------------------------------
# The simulator
# ---------------------------------------------------------------------------

class Simulator:
    def __init__(self, env: Optional[Dict[str, str]] = None):
        if env is not None:
            os.environ.update(env)
        self.project = _env("PROJECT_SECURE", "mitre-secure")
        self.account = _env("SIM_ACCOUNT", SIM_ACCOUNT_DEFAULT)
        self.project_number = _env("SIM_PROJECT_NUMBER", SIM_PROJECT_NUMBER_DEFAULT)
        self.external_ip = _env("SIM_EXTERNAL_IP", SIM_EXTERNAL_IP_DEFAULT)
        self.internal_ip = _env("SIM_INTERNAL_IP", SIM_INTERNAL_IP_DEFAULT)
        self.org_id = _env("ORG_ID", SIM_ORG_ID_DEFAULT)
        self.technique = os.environ.get("MITRE_TECHNIQUE", "")
        self.audit_log = os.environ.get("AUDIT_LOG_FILE", "")
        self.state = State(os.environ.get("SIM_STATE_DIR"))

    # -- audit log ---------------------------------------------------------
    @staticmethod
    def audit_method(tool: str, args: Sequence[str]) -> str:
        if tool == "gsutil":
            sub = [a for a in args if not a.startswith("-")]
            if sub and sub[0] in GSUTIL_METHODS:
                return GSUTIL_METHODS[sub[0]]
            return "storage.GenericMethod"
        if tool == "curl":
            url = " ".join(args)
            for needle, method in CURL_METHODS:
                if needle in url:
                    return method
        if tool != "gcloud":
            return TOOL_METHODS.get(tool, f"{tool}.exec")
        parsed = ParsedCommand(args)
        cmd = " ".join(parsed.group + ([parsed.verb] if parsed.verb else []) + parsed.operands[:1])
        for needle, method in AUDIT_METHODS:
            if cmd.startswith(needle) or f" {needle}" in f" {cmd}":
                return method
        if parsed.group and parsed.verb:
            # Unknown command: derive a stable, descriptive method name
            # (``artifacts tags add`` -> ``gcloud.artifacts.tags.add``).
            return "gcloud." + ".".join(parsed.group + [parsed.verb])
        return "google.cloud.GenericMethod"

    @staticmethod
    def is_local_only(tool: str, args: Sequence[str]) -> bool:
        """Commands that never reach a Google API (and so leave no audit
        trail): local configuration and credential-store reads."""
        if tool != "gcloud":
            return False
        p = ParsedCommand(args)
        # ``auth activate-service-account`` only reads a key file and stores
        # credentials locally; a bad key fails before any API call.
        return p.kind in ("config", "components", "info", "topic") or (
            p.kind == "auth" and p.verb in ("list", "activate-service-account"))

    def write_audit(self, tool: str, args: Sequence[str], status: str,
                    resource: str = "") -> None:
        if not self.audit_log or self.is_local_only(tool, args):
            return
        method = self.audit_method(tool, args)
        entry = {
            "timestamp": _now(),
            "tool": tool,
            "technique": self.technique,
            "command": " ".join(args),
            "method": method,
            "principal": self.account,
            "project": self._target_project(args),
            "resource": resource,
            "status": status,
        }
        path = Path(self.audit_log)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as fh:
            fh.write(json.dumps(entry) + "\n")

    def _resource_name(self, tool: str, args: Sequence[str]) -> str:
        if tool != "gcloud":
            ops = [a for a in args if a.startswith("gs://")]
            return ops[-1] if ops else ""
        parsed = ParsedCommand(args)
        if not parsed.name or parsed.kind in ("logging", "config"):
            return ""
        loc = parsed.flag("zone", "region", "location")
        scope = f"/{'zones' if parsed.flag('zone') else 'locations'}/{loc}" if loc else ""
        collection = parsed.group[-1] if parsed.group else ""
        return f"projects/{self._target_project(args)}{scope}/{collection}/{parsed.name}"

    def _target_project(self, args: Sequence[str]) -> str:
        parsed = ParsedCommand(args)
        proj = parsed.flag("project", "p")
        if proj:
            return proj
        if parsed.kind == "projects" and parsed.name:
            return parsed.name
        return _env("SIM_ACTIVE_PROJECT", self.project)

    # -- entry point -------------------------------------------------------
    def run(self, tool: str, args: Sequence[str]) -> Tuple[int, str, str]:
        """Execute one simulated CLI call. Returns (exit, stdout, stderr)."""
        try:
            if tool == "gcloud":
                out = self.gcloud(ParsedCommand(args))
            elif tool == "gsutil":
                out = self.gsutil(list(args))
            else:
                out = self.tool(tool, list(args))
        except SimError as exc:
            self.write_audit(tool, args, f"DENIED (SIMULATED): {exc}", self._resource_name(tool, args))
            self.state.save()
            return exc.code, "", f"ERROR: ({tool}) {exc}\n"
        self.write_audit(tool, args, "SUCCESS (SIMULATED)", self._resource_name(tool, args))
        if tool == "gcloud":
            self.write_guest_exec(ParsedCommand(args))
        self.state.save()
        return 0, (out + "\n") if out else "", ""

    def write_guest_exec(self, p: ParsedCommand) -> None:
        """``gcloud compute ssh VM --command=CMD`` runs CMD on the guest.
        With the Ops Agent shipping auditd records to Cloud Logging (log ID
        ``auditd``) that leaves a process-execution trail; record it so
        guest-level detections can be tested offline."""
        cmd = p.flag("command")
        if p.kind != "compute" or p.verb != "ssh" or not cmd or not p.name or not self.audit_log:
            return
        instance = p.name.split("@")[-1]
        zone = p.flag("zone") or "us-central1-a"
        project = p.flag("project") or self.project
        entry = {
            "timestamp": _now(),
            "tool": "guest",
            "technique": self.technique,
            "command": cmd,
            "method": GUEST_EXEC_METHOD,
            "principal": self.account,
            "project": project,
            "resource": f"projects/{project}/zones/{zone}/instances/{instance}",
            "status": "SUCCESS (SIMULATED)",
        }
        with Path(self.audit_log).open("a") as fh:
            fh.write(json.dumps(entry) + "\n")

    # -- policy enforcement ------------------------------------------------
    def _policy(self, constraint: str) -> Optional[Dict[str, Any]]:
        return self.state.data["org_policies"].get(constraint)

    def _enforced(self, constraint: str) -> bool:
        pol = self._policy(constraint)
        return bool(pol and (pol.get("enforce") or pol.get("denyAll")))

    def _allowed_values(self, constraint: str) -> Optional[List[str]]:
        pol = self._policy(constraint)
        if pol and pol.get("allowedValues"):
            return list(pol["allowedValues"])
        return None

    def _deny(self, constraint: str, what: str) -> None:
        raise SimError(
            f"FAILED_PRECONDITION: Operation denied by org policy on resource "
            f"'projects/{self.project_number}': [constraints/{constraint}] {what}",
            code=1,
        )

    def _check_location(self, p: ParsedCommand) -> None:
        allowed = self._allowed_values("gcp.resourceLocations")
        if not allowed:
            return
        loc = p.flag("zone", "region", "location", "l")
        if not loc:
            return
        regions = [re.sub(r"^in:|-locations$", "", a) for a in allowed]
        if not any(loc == r or loc.startswith(r + "-") or loc.startswith(r) for r in regions):
            self._deny("gcp.resourceLocations", f"Location '{loc}' violates the allowed locations {allowed}.")

    def _check_member(self, member: str) -> None:
        bare = member.split(":", 1)[-1]
        if bare in PUBLIC_MEMBERS:
            if self._enforced("iam.allowedPolicyMemberDomains") or self._allowed_values("iam.allowedPolicyMemberDomains"):
                self._deny("iam.allowedPolicyMemberDomains", f"Member '{member}' is outside the allowed domains.")

    def _set_org_policy(self, p: ParsedCommand) -> str:
        path = p.name
        if not path or not Path(path).exists():
            raise SimError(f"Unable to read policy file [{path}]")
        try:
            doc = json.loads(Path(path).read_text())
        except ValueError as exc:
            raise SimError(f"Invalid policy file [{path}]: {exc}")
        constraint = doc.get("name", "").rsplit("/", 1)[-1]
        if not constraint:
            raise SimError(f"Policy file [{path}] has no 'name'")
        rule: Dict[str, Any] = {}
        for r in doc.get("spec", {}).get("rules", []):
            if r.get("enforce") is not None:
                rule["enforce"] = bool(r["enforce"])
            if r.get("denyAll"):
                rule["denyAll"] = True
            if r.get("allowAll"):
                rule["allowAll"] = True
            vals = r.get("values", {})
            if vals.get("allowedValues"):
                rule.setdefault("allowedValues", []).extend(vals["allowedValues"])
            if vals.get("deniedValues"):
                rule.setdefault("deniedValues", []).extend(vals["deniedValues"])
        self.state.data["org_policies"][constraint] = rule
        return json.dumps({"name": doc["name"], "spec": doc.get("spec", {})}, indent=2)

    def _describe_org_policy(self, p: ParsedCommand) -> str:
        constraint = (p.name or "").replace("constraints/", "")
        rule = self._policy(constraint)
        if rule is None:
            raise SimError(f"NOT_FOUND: Requested entity was not found: policy [{constraint}]")
        rules = [dict(rule)] if not rule.get("allowedValues") else [{"values": {"allowedValues": rule["allowedValues"]}}]
        doc = {"name": f"projects/{self.project_number}/policies/{constraint}", "spec": {"rules": rules}}
        fmt = p.flag("format")
        kind, fields = _split_format(fmt)
        if kind in ("value", "get") and fields:
            return render([doc], fmt, single=True)
        if kind == "json":
            return json.dumps(doc, indent=2)
        return _to_yaml(doc)

    # -- gcloud ------------------------------------------------------------
    def gcloud(self, p: ParsedCommand) -> str:
        kind, verb, name = p.kind, p.verb, p.name
        fmt = p.flag("format")
        cmd = f"{kind} {verb or ''}".strip()

        # Configuration & auth -------------------------------------------
        if cmd == "config get-value":
            key = name or ""
            if key == "project":
                return _env("SIM_ACTIVE_PROJECT", self.project)
            if key == "account":
                return self.account
            return ""
        if cmd == "config set":
            if name == "project" and len(p.operands) > 1:
                os.environ["SIM_ACTIVE_PROJECT"] = p.operands[1]
            return ""
        if cmd == "auth list":
            return render([{"account": self.account, "status": "ACTIVE"}], fmt or "value(account)", single=False)
        if cmd == "auth activate-service-account":
            # Activating a key is local (gcloud reads the file and stores the
            # credential), so it leaves no audit log. The simulator still
            # rejects anything that is not a key minted by `keys create`.
            key_file = p.flag("key-file")
            if key_file and not Path(key_file).exists():
                raise SimError(f"Unable to read file [{key_file}]: No such file or directory", code=1)
            if key_file:
                try:
                    key = json.loads(Path(key_file).read_text())
                except ValueError:
                    key = {}
                if key.get("type") != "service_account" or key.get("private_key_id") != "simulated":
                    raise SimError(f"There was a problem refreshing your current auth tokens: invalid_grant: "
                                   f"Invalid JWT Signature (key file [{key_file}])", code=1)
            return ""
        if cmd == "auth print-access-token":
            self._check_impersonation(p)
            return "ya29.simulated-access-token"
        if cmd == "auth print-identity-token":
            self._check_impersonation(p)
            return "eyJhbGciOiJSUzI1NiJ9.eyJzaW11bGF0ZWQiOnRydWV9.c2ln"
        if kind == "auth":
            return ""

        # Organization & projects ------------------------------------------
        if cmd == "organizations list":
            return render([{"ID": self.org_id, "id": self.org_id, "name": f"organizations/{self.org_id}",
                            "displayName": "example.com"}], fmt or "value(ID)", single=False)
        if cmd == "projects describe":
            proj = {"projectId": name or self.project, "projectNumber": self.project_number,
                    "lifecycleState": "ACTIVE", "name": name or self.project,
                    "parent": self.state.data["metadata"].get(f"parent/{name}",
                                                               {"type": "organization", "id": self.org_id})}
            return render([proj], fmt or "value(projectNumber)", single=True)
        if kind in ("projects", "organizations", "resource-manager folders",
                    "iam service-accounts", "storage buckets", "pubsub topics",
                    "secrets", "functions", "run services", "kms keys") and verb in (
                "add-iam-policy-binding", "remove-iam-policy-binding", "get-iam-policy", "set-iam-policy"):
            return self._iam(p)
        if cmd == "projects move":
            folder = p.flag("folder")
            parent = {"type": "folder", "id": folder} if folder else {"type": "organization", "id": p.flag("organization")}
            self.state.data["metadata"][f"parent/{name}"] = parent
            return ""

        # Org policies -----------------------------------------------------
        if kind in ("org-policies", "resource-manager org-policies"):
            if verb == "set-policy":
                return self._set_org_policy(p)
            if verb == "describe":
                return self._describe_org_policy(p)
            if verb in ("reset", "delete", "reset-policy"):
                self.state.data["org_policies"].pop((name or "").replace("constraints/", ""), None)
                return ""
            if verb == "list":
                return "\n".join(f"constraints/{c}" for c in self.state.data["org_policies"])
            if verb in ("enable-enforce", "disable-enforce"):
                # Legacy Resource Manager v1 boolean-constraint commands.
                constraint = (name or "").replace("constraints/", "")
                self.state.data["org_policies"][constraint] = {"enforce": verb == "enable-enforce"}
                return ""
            return ""

        # VPC Service Controls ---------------------------------------------
        if cmd == "access-context-manager policies list":
            return render([{"name": "accessPolicies/222222222222", "title": "default"}], fmt or "value(name)", single=False)
        if cmd == "access-context-manager perimeters create":
            services = (p.flag("restricted-services") or "").split(",")
            resources = (p.flag("resources") or "").split(",")
            self.state.data["perimeters"].append({"name": name, "services": services, "resources": resources})
            return ""
        if cmd == "access-context-manager perimeters delete":
            self.state.data["perimeters"] = [x for x in self.state.data["perimeters"] if x["name"] != name]
            return ""

        # Telemetry ----------------------------------------------------------
        if cmd == "logging read":
            return self._logging_read(p)
        if cmd == "scc findings list":
            return ""  # no active findings in a simulated organization

        # Project-level metadata ----------------------------------------------
        if kind == "compute project-info":
            meta = self.state.data["metadata"].setdefault("project-info", [])
            if verb == "add-metadata":
                self._check_os_login(p)
                self._merge_metadata(meta, p)
                if self._enforced("compute.disableSerialPortAccess") and _meta_get(meta, "serial-port-enable") in ("true", "TRUE", "1"):
                    meta[:] = [m for m in meta if m["key"] != "serial-port-enable"]
                    self._deny("compute.disableSerialPortAccess", "Serial port access is disabled.")
                return ""
            if verb == "remove-metadata":
                keys = (p.flag("keys") or "").split(",")
                meta[:] = [m for m in meta if m["key"] not in keys]
                return ""
            if verb == "describe":
                info = {"name": self.project, "commonInstanceMetadata": {"items": list(meta)}}
                return render([info], fmt or "yaml", single=True)
            return ""

        # Storage objects ----------------------------------------------------
        if kind == "storage" and verb in ("cp", "mv", "cat", "ls", "rm") or (kind.startswith("storage ") and kind.split()[1] in ("cp", "mv", "cat", "ls", "rm")):
            sub = verb if verb else kind.split()[1]
            ops = p.operands if verb else p.positionals[2:]
            return self._storage_objects(sub, ops, recursive="r" in p.flags or "recursive" in p.flags)

        # Pub/Sub -------------------------------------------------------------
        if cmd == "pubsub subscriptions pull":
            events = self.state.data["events"]
            msgs = [{"ackId": f"ack-{i}", "message": {"attributes": e, "data": "", "messageId": str(i)}}
                    for i, e in enumerate(events)]
            if "auto-ack" in p.flags:
                self.state.data["events"] = []
            return json.dumps(msgs[: int(p.flag("limit") or 1)], indent=2) if msgs else "[]"

        # Policy guards on create-style calls -------------------------------
        if verb in ("create", "deploy", "create-oidc", "create-saml", "upload", "snapshot"):
            self._check_location(p)
        if cmd == "iam service-accounts keys create":
            if self._enforced("iam.disableServiceAccountKeyCreation"):
                self._deny("iam.disableServiceAccountKeyCreation", "Key creation is not allowed on this service account.")
            path = name
            if path:
                Path(path).write_text(json.dumps({
                    "type": "service_account", "project_id": self.project,
                    "private_key_id": "simulated", "private_key": "SIMULATED-NOT-A-REAL-KEY",
                    "client_email": p.flag("iam-account") or self.account,
                }, indent=2))
            return ""
        if cmd == "iam service-accounts keys upload" and self._enforced("iam.disableServiceAccountKeyUpload"):
            self._deny("iam.disableServiceAccountKeyUpload", "Key upload is not allowed.")
        if cmd == "iam service-accounts create" and self._enforced("iam.disableServiceAccountCreation"):
            self._deny("iam.disableServiceAccountCreation", "Service account creation is not allowed.")
        if kind == "iam workload-identity-pools providers" and verb in ("create-oidc", "create-saml"):
            allowed = self._allowed_values("iam.workloadIdentityPoolProviders")
            issuer = p.flag("issuer-uri") or ""
            if allowed is not None and not any(issuer.startswith(a) for a in allowed) or self._enforced("iam.workloadIdentityPoolProviders"):
                self._deny("iam.workloadIdentityPoolProviders", f"Issuer '{issuer}' is not an allowed identity provider.")
        if cmd == "compute instances create":
            if self._enforced("compute.vmExternalIpAccess") and "no-address" not in p.flags:
                self._deny("compute.vmExternalIpAccess", "External IP address access is not allowed for this instance.")
            image_project = p.flag("image-project")
            trusted = self._allowed_values("compute.trustedImageProjects")
            if trusted is not None and image_project and f"projects/{image_project}" not in trusted:
                self._deny("compute.trustedImageProjects", f"Image project '{image_project}' is not trusted.")
            if self._enforced("compute.vmCanIpForward") and "can-ip-forward" in p.flags:
                self._deny("compute.vmCanIpForward", "IP forwarding is not allowed.")
        if cmd == "compute routers nats create":
            allowed = self._allowed_values("compute.restrictCloudNATUsage")
            region = p.flag("region") or ""
            if allowed is not None and not any(f"/regions/{region}/" in a for a in allowed):
                self._deny("compute.restrictCloudNATUsage", f"Cloud NAT is not allowed in region '{region}'.")
        if cmd == "compute instances get-serial-port-output" and self._enforced("compute.disableSerialPortAccess"):
            self._deny("compute.disableSerialPortAccess", "Serial port access is disabled.")
        if kind in ("run", "run services") and verb == "deploy" and "allow-unauthenticated" in p.flags:
            if self._allowed_values("run.allowedIngress") and "all" not in self._allowed_values("run.allowedIngress"):
                self._deny("run.allowedIngress", "Ingress 'all' is not allowed.")

        if kind == "monitoring policies":
            return self._monitoring_policy(p)

        # Generic resource model -------------------------------------------
        return self._resource(p)

    def _monitoring_policy(self, p: ParsedCommand) -> str:
        """Cloud Monitoring alert policies: stored from --policy-from-file
        and listable by ``userLabels.<key>="<value>"`` filters, so deploy
        scripts can tell create from update."""
        store = self.state.resources("monitoring policies")
        fmt = p.flag("format")
        if p.verb in ("create", "update"):
            src = p.flag("policy-from-file")
            if not src:
                raise SimError("ERROR: (gcloud.alpha.monitoring.policies) --policy-from-file is required", code=2)
            try:
                policy = json.loads(Path(src).read_text())
            except (OSError, ValueError) as exc:
                raise SimError(f"ERROR: (gcloud.alpha.monitoring.policies) invalid policy file: {exc}", code=1)
            name = p.name if p.verb == "update" and p.name else \
                f"projects/{self.project}/alertPolicies/{1000 + len(store) + 1}"
            policy["name"] = name
            store[name] = policy
            return render([policy], fmt, single=True) if fmt else ""
        if p.verb == "list":
            items = list(store.values())
            for key, value in re.findall(r'userLabels\.(\w+)\s*=\s*"?([^"\s)]+)', p.flag("filter") or ""):
                items = [i for i in items if i.get("userLabels", {}).get(key) == value]
            return render(items, fmt or "value(name)", single=False)
        if p.verb == "delete":
            store.pop(p.name or "", None)
            return ""
        res = store.get(p.name or "")
        if res is None:
            raise SimError(f"NOT_FOUND: alert policy '{p.name}' was not found")
        return render([res], fmt, single=True)

    def _check_os_login(self, p: ParsedCommand) -> None:
        """compute.requireOsLogin "prevents metadata updates that disable OS
        Login at the project or instance level"."""
        if not self._enforced("compute.requireOsLogin"):
            return
        for raw in p.flag_values("metadata"):
            for kv in _split_metadata(raw):
                key, _, value = kv.partition("=")
                if key.lower() == "enable-oslogin" and value.lower() in ("false", "0", "no"):
                    self._deny("compute.requireOsLogin", "OS Login is required and cannot be disabled.")

    def _check_impersonation(self, p: ParsedCommand) -> None:
        sa = p.flag("impersonate-service-account")
        if not sa:
            return
        if sa in self.state.deleted("iam service-accounts") or sa.split("@")[0] in self.state.deleted("iam service-accounts"):
            raise SimError(f"NOT_FOUND: Service account {sa} does not exist.")

    # -- IAM -------------------------------------------------------------
    def _iam(self, p: ParsedCommand) -> str:
        resource = f"{p.kind}/{p.name}"
        if p.verb == "get-iam-policy":
            bindings = list(self.state.policy(resource))
            if p.kind == "projects":
                bindings = [{"role": "roles/owner", "members": [f"user:{self.account}"]}] + bindings
            policy = {"bindings": bindings, "etag": "BwSimulated=", "version": 3 if any("condition" in b for b in bindings) else 1}
            fmt = p.flag("format")
            kind, fields = _split_format(fmt)
            if kind == "json":
                return json.dumps(policy, indent=2)
            if kind in ("value", "get", "table", "csv"):
                if any(f.startswith("bindings") for f in fields):
                    flat = [{"bindings": {"role": b["role"], "members": m, "condition": b.get("condition")}}
                            for b in bindings for m in b["members"]]
                    return render(flat, fmt, single=False)
                return render([policy], fmt, single=True)
            return _to_yaml(policy)
        if p.verb == "set-iam-policy":
            path = p.operands[1] if len(p.operands) > 1 else None
            if path and Path(path).exists():
                try:
                    doc = json.loads(Path(path).read_text())
                except ValueError:
                    doc = {}
                self.state.data["iam"][resource] = [b for b in doc.get("bindings", []) if b.get("role") != "roles/owner"]
            return ""
        member = p.flag("member") or ""
        role = p.flag("role") or ""
        if p.verb == "add-iam-policy-binding":
            self._check_member(member)
            if p.kind == "storage buckets" and member.split(":", 1)[-1] in PUBLIC_MEMBERS and self._enforced("storage.publicAccessPrevention"):
                self._deny("storage.publicAccessPrevention", "Public access prevention is enforced on this bucket.")
            self.state.add_binding(resource, role, member, p.flag("condition"))
        else:
            self.state.remove_binding(resource, role, member)
        return ""

    # -- metadata ----------------------------------------------------------
    @staticmethod
    def _merge_metadata(items: List[Dict[str, str]], p: ParsedCommand) -> None:
        pairs: List[Tuple[str, str]] = []
        for raw in p.flag_values("metadata"):
            for kv in _split_metadata(raw):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    pairs.append((k, v))
        for raw in p.flag_values("metadata-from-file"):
            for kv in raw.split(","):
                if "=" in kv:
                    k, fpath = kv.split("=", 1)
                    try:
                        pairs.append((k, Path(fpath).read_text()))
                    except OSError:
                        raise SimError(f"Unable to read file [{fpath}]")
        for k, v in pairs:
            for item in items:
                if item["key"] == k:
                    item["value"] = v
                    break
            else:
                items.append({"key": k, "value": v})

    # -- logging -----------------------------------------------------------
    def _logging_read(self, p: ParsedCommand) -> str:
        flt = p.name or ""
        limit = int(p.flag("limit") or 10)
        wanted = re.findall(r'protoPayload\.methodName\s*[:=]\s*\\?"([^"\\]+)', flt)
        entries: List[Dict[str, Any]] = []
        if self.audit_log and Path(self.audit_log).exists():
            for line in Path(self.audit_log).read_text().splitlines():
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if self.technique and ev.get("technique") != self.technique:
                    continue
                if ev.get("method", "").startswith("google.logging.v2.LoggingServiceV2.List"):
                    continue
                if wanted and not any(w in ev.get("method", "") for w in wanted):
                    continue
                entries.append(to_log_entry(ev, default_project=self.project))
        entries = list(reversed(entries))[:limit]
        if not entries:
            return ""
        return render(entries, p.flag("format"), single=False)

    # -- storage -----------------------------------------------------------
    def _bucket_in_perimeter(self, bucket: str) -> bool:
        return bucket in self.state.resources("storage buckets")

    def _check_vpc_sc(self, src: str, dst: str) -> None:
        if not any("storage.googleapis.com" in x["services"] for x in self.state.data["perimeters"]):
            return
        if src.startswith("gs://") and dst.startswith("gs://"):
            sb, db = _bucket(src), _bucket(dst)
            if self._bucket_in_perimeter(sb) and not self._bucket_in_perimeter(db):
                raise SimError(
                    "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: "
                    "SIMULATED (VPC Service Controls: RESOURCES_NOT_IN_SAME_SERVICE_PERIMETER)", code=1)

    def _match(self, pattern: str) -> List[str]:
        """Object keys matching a gs:// URL, prefix or wildcard."""
        objects: Dict[str, str] = self.state.data["objects"]
        if any(c in pattern for c in "*?["):
            return sorted(k for k in objects if fnmatch.fnmatchcase(k, pattern)
                          or fnmatch.fnmatchcase(k, pattern.rstrip("*") + "*"))
        prefix = pattern.rstrip("/")
        return sorted(k for k in objects if k == prefix or k.startswith(prefix + "/"))

    def _storage_objects(self, sub: str, ops: List[str], recursive: bool = False) -> str:
        objects: Dict[str, str] = self.state.data["objects"]
        if sub in ("cp", "mv"):
            if len(ops) < 2:
                raise SimError(f"{sub}: missing destination")
            *srcs, dst = ops
            for src in srcs:
                self._check_vpc_sc(src, dst)
                if src.startswith("gs://") and not dst.startswith("gs://"):
                    keys = self._match(src)
                    if not keys:
                        raise SimError(f"NotFoundException: 404 {src} does not exist.")
                    target = Path(dst)
                    if target.is_dir() or len(keys) > 1:
                        target.mkdir(parents=True, exist_ok=True)
                        for k in keys:
                            (target / k.rsplit("/", 1)[-1]).write_text(objects[k])
                    else:
                        target.write_text(objects[keys[0]])
                elif not src.startswith("gs://"):
                    sp = Path(src)
                    files = [sp] if sp.is_file() else ([f for f in sp.rglob("*") if f.is_file()][:50] if sp.is_dir() else [])
                    if not files:
                        raise SimError(f"CommandException: No URLs matched: {src}")
                    for f in files:
                        key = _object_key(sp, f, dst)
                        try:
                            objects[key] = f.read_text(errors="replace")[:4096]
                        except OSError:
                            objects[key] = ""
                        self._notify(key)
                else:
                    keys = self._match(src)
                    if not keys:
                        raise SimError(f"NotFoundException: 404 {src} does not exist.")
                    for k in keys:
                        new_key = dst.rstrip("/") + "/" + k.rsplit("/", 1)[-1] if (len(keys) > 1 or dst.endswith("/")) else dst
                        objects[new_key] = objects[k]
                        self._notify(new_key)
                    if sub == "mv":
                        for k in keys:
                            objects.pop(k, None)
                if sub == "mv" and src.startswith("gs://") and not dst.startswith("gs://"):
                    objects.pop(src.rstrip("/"), None)
            return ""
        if sub == "cat":
            out = []
            for src in ops:
                if src not in objects:
                    raise SimError(f"NotFoundException: 404 {src} does not exist.")
                out.append(objects[src])
            return "".join(out).rstrip("\n")
        if sub == "ls":
            if not ops:
                return "\n".join(f"gs://{b}/" for b in self.state.resources("storage buckets"))
            listing: List[str] = []
            for src in ops:
                # Buckets this run never created are treated as pre-existing
                # (e.g. an attacker-controlled exfiltration bucket in another
                # project); only buckets deleted during the run are gone.
                if _bucket(src) in self.state.deleted("storage buckets") and not self._match(src):
                    raise SimError(f"BucketNotFoundException: 404 gs://{_bucket(src)} bucket does not exist.")
                listing += self._match(src)
            return "\n".join(listing)
        if sub == "rm":
            for src in ops:
                hits = self._match(src) if (recursive or any(c in src for c in "*?[")) else [k for k in objects if k == src]
                for k in hits:
                    objects.pop(k, None)
            return ""
        return ""

    def _notify(self, key: str) -> None:
        bucket = _bucket(key)
        if bucket in self.state.data["notifications"]:
            self.state.data["events"].append({"eventType": "OBJECT_FINALIZE", "bucketId": bucket,
                                              "objectId": key.split("/", 3)[-1]})

    # -- gsutil --------------------------------------------------------------
    def gsutil(self, args: List[str]) -> str:
        positional: List[str] = []
        flags: Dict[str, str] = {}
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-p", "-l", "-c", "-t", "-f", "-k", "-s", "-b") and i + 1 < len(args) and not args[i + 1].startswith("-"):
                flags[a] = args[i + 1]
                i += 2
                continue
            if a.startswith("-"):
                flags[a] = "true"
            else:
                positional.append(a)
            i += 1
        if not positional:
            return ""
        sub, ops = positional[0], positional[1:]
        if sub == "mb":
            loc = flags.get("-l")
            allowed = self._allowed_values("gcp.resourceLocations")
            if allowed and loc and not any(loc.lower().startswith(re.sub(r"^in:|-locations$", "", a)) for a in allowed):
                self._deny("gcp.resourceLocations", f"Location '{loc}' violates the allowed locations {allowed}.")
            for b in ops:
                self.state.resources("storage buckets")[_bucket(b)] = {"name": _bucket(b), "location": loc or "US"}
                if _bucket(b) in self.state.deleted("storage buckets"):
                    self.state.deleted("storage buckets").remove(_bucket(b))
            return ""
        if sub == "rb":
            for b in ops:
                self.state.resources("storage buckets").pop(_bucket(b), None)
                self.state.deleted("storage buckets").append(_bucket(b))
            return ""
        if sub == "kms" and ops[:1] == ["serviceaccount"]:
            return f"service-{self.project_number}@gs-project-accounts.iam.gserviceaccount.com"
        if sub == "notification" and ops[:1] == ["create"]:
            for b in ops[1:]:
                self.state.data["notifications"][_bucket(b)] = flags.get("-t", "")
            return ""
        if sub == "iam" and ops[:1] == ["ch"] and len(ops) >= 3:
            member = ops[1].rsplit(":", 1)[0]
            self._check_member(member)
            if member in PUBLIC_MEMBERS and self._enforced("storage.publicAccessPrevention"):
                self._deny("storage.publicAccessPrevention", "Public access prevention is enforced on this bucket.")
            return ""
        if sub == "ls" and "-p" in flags and not ops:
            return self._storage_objects("ls", [])
        if sub in ("cp", "mv", "cat", "ls", "rm"):
            return self._storage_objects(sub, ops, recursive="-r" in flags or "-R" in flags)
        if sub == "lifecycle" and ops[:1] == ["get"]:
            return json.dumps(self.state.data["metadata"].get(f"lifecycle/{_bucket(ops[1])}", {}))
        if sub == "lifecycle" and ops[:1] == ["set"] and len(ops) >= 3:
            try:
                self.state.data["metadata"][f"lifecycle/{_bucket(ops[2])}"] = json.loads(Path(ops[1]).read_text())
            except (OSError, ValueError):
                raise SimError(f"Unable to read lifecycle config [{ops[1]}]")
            return ""
        return ""

    # -- other tools (curl, ssh, bq, ...) ----------------------------------
    def tool(self, tool: str, args: List[str]) -> str:
        joined = " ".join(args)
        if tool == "curl":
            if "%{http_code}" in joined:
                return "200"
            if "metadata.google.internal" in joined or "169.254.169.254" in joined:
                if "token" in joined:
                    return json.dumps({"access_token": "ya29.simulated-metadata-token", "expires_in": 3599, "token_type": "Bearer"})
                if "email" in joined:
                    return f"{self.project_number}-compute@developer.gserviceaccount.com"
                return "simulated-metadata-value"
            if "storage.googleapis.com/storage/v1/b" in joined:
                buckets = list(self.state.resources("storage buckets")) or ["mock-bucket"]
                return json.dumps({"kind": "storage#buckets",
                                   "items": [{"kind": "storage#bucket", "id": b, "name": b} for b in buckets]}, indent=1)
            return json.dumps({"kind": "simulated#response", "id": "simulated", "name": "simulated"})
        if tool == "bq":
            m = re.search(r"VALUES\s*\((.*)\)", joined, re.I | re.S)
            rows = self.state.data["metadata"].setdefault("bq_rows", [])
            if m:
                rows.append(m.group(1))
                return ""
            if re.search(r"\bSELECT\b", joined, re.I):
                return "\n".join(rows)
            return ""
        return ""

    # -- generic resources -------------------------------------------------
    def _default_resource(self, kind: str, name: str) -> Dict[str, Any]:
        zone = "us-east1-b"
        res: Dict[str, Any] = {
            "name": name,
            "id": "4444444444444444444",
            "status": "RUNNING",
            "state": "ACTIVE",
            "zone": f"https://www.googleapis.com/compute/v1/projects/{self.project}/zones/{zone}",
            "selfLink": f"https://www.googleapis.com/compute/v1/projects/{self.project}/{kind.replace(' ', '/')}/{name}",
            "networkInterfaces": [{
                "network": f"https://www.googleapis.com/compute/v1/projects/{self.project}/global/networks/default",
                "networkIP": self.internal_ip,
                "accessConfigs": [{"natIP": self.external_ip, "type": "ONE_TO_ONE_NAT"}],
            }],
            "disks": [{"source": f"https://www.googleapis.com/compute/v1/projects/{self.project}/zones/{zone}/disks/{name}",
                       "boot": True}],
            "metadata": {"items": []},
            "network": f"https://www.googleapis.com/compute/v1/projects/{self.project}/global/networks/default",
            "parent": f"organizations/{self.org_id}",
            "creationTimestamp": _now(),
        }
        if kind == "iam service-accounts":
            email = name if "@" in name else f"{name}@{self.project}.iam.gserviceaccount.com"
            res.update({"email": email, "name": f"projects/{self.project}/serviceAccounts/{email}", "disabled": False})
        if kind == "resource-manager folders":
            res["name"] = name if name.startswith("folders/") else f"folders/{name}"
        return res

    def _resource(self, p: ParsedCommand) -> str:
        kind, verb, name = p.kind, p.verb, p.name
        store = self.state.resources(kind)
        deleted = self.state.deleted(kind)
        fmt = p.flag("format")

        def key_for(n: str) -> str:
            if kind == "iam service-accounts" and "@" in n:
                return n.split("@")[0]
            if kind == "storage buckets":
                return _bucket(n)
            return n

        if verb in ("create", "deploy", "create-oidc", "create-saml"):
            if kind == "resource-manager folders":
                name = f"folders/{100000000000 + len(store) + 1}"
            if not name:
                return ""
            res = self._default_resource(kind, key_for(name))
            if kind == "compute instances" and "no-address" in p.flags:
                res["networkInterfaces"][0]["accessConfigs"] = []
            if kind == "resource-manager folders":
                parent = p.flag("folder")
                res["parent"] = f"folders/{parent}" if parent else f"organizations/{p.flag('organization') or self.org_id}"
                res["displayName"] = p.flag("display-name")
            self._merge_metadata(res["metadata"]["items"], p)
            store[key_for(name)] = res
            if key_for(name) in deleted:
                deleted.remove(key_for(name))
            return render([res], fmt, single=True) if fmt else ""
        if verb == "delete":
            for n in p.operands or []:
                store.pop(key_for(n), None)
                if key_for(n) not in deleted:
                    deleted.append(key_for(n))
            return ""
        if verb in ("describe", "get"):
            if not name:
                return ""
            if key_for(name) in deleted:
                raise SimError(f"NOT_FOUND: The resource '{name}' was not found")
            res = store.get(key_for(name)) or self._default_resource(kind, name)
            return render([res], fmt, single=True)
        if verb == "list":
            items = list(store.values())
            flt = p.flag("filter") or ""
            m = re.search(r'(?:name|email|displayName)\s*[:=~]\s*"?([^"\s)]+)', flt)
            if m:
                needle = m.group(1)
                items = [i for i in items if needle in json.dumps(i)]
            elif not items:
                items = [self._default_resource(kind, f"mock-{kind.split()[-1].rstrip('s')}")]
            limit = p.flag("limit")
            if limit and limit.isdigit():
                items = items[: int(limit)]
            return render(items, fmt or "value(name)", single=False)
        res = store.get(key_for(name)) if name else None
        if res is None and name:
            if key_for(name) in deleted:
                raise SimError(f"NOT_FOUND: The resource '{name}' was not found")
            res = self._default_resource(kind, name)
            store[key_for(name)] = res
        if res is not None:
            if verb == "stop" or verb == "suspend":
                res["status"] = "TERMINATED" if verb == "stop" else "SUSPENDED"
            elif verb in ("start", "resume", "reset"):
                res["status"] = "RUNNING"
            elif verb == "add-metadata":
                self._check_os_login(p)
                self._merge_metadata(res["metadata"]["items"], p)
            elif verb == "remove-metadata":
                keys = (p.flag("keys") or "").split(",")
                res["metadata"]["items"] = [m for m in res["metadata"]["items"] if m["key"] not in keys]
            elif verb in ("update", "patch", "set-machine-type", "set-service-account", "set-labels", "add-labels"):
                for k, v in p.flags.items():
                    if k not in ("project", "zone", "region", "quiet", "format", "location"):
                        res[k] = v
            elif verb == "disable":
                res["disabled"] = True
            elif verb == "enable":
                res["disabled"] = False
            elif verb == "get-serial-port-output":
                return _serial_output(res)
        return render([res], fmt, single=True) if fmt and res is not None else ""


def _serial_output(res: Dict[str, Any]) -> str:
    """Console output of an instance: boot messages followed by the text
    its startup script echoes, as if the script ran to completion."""
    lines = [f"[    0.000000] Linux version 6.1.0 (simulated) instance {res.get('name')}",
             "google_metadata_script_runner: starting startup scripts"]
    script = _meta_get(res.get("metadata", {}).get("items", []), "startup-script") or ""
    for m in re.finditer(r"""\becho\s+(?:-e\s+)?(["'])(.*?)\1""", script):
        lines.append(f"startup-script: {m.group(2)}")
    lines.append("google_metadata_script_runner: Finished running startup scripts.")
    return "\n".join(lines)


def _split_metadata(raw: str) -> List[str]:
    """Split ``k1=v1,k2=v2`` on commas that start a new ``key=``."""
    parts = re.split(r",(?=[A-Za-z0-9_-]+=)", raw)
    return [p for p in parts if p]


def _meta_get(items: List[Dict[str, str]], key: str) -> Optional[str]:
    for i in items:
        if i["key"] == key:
            return i["value"]
    return None


def _object_key(src: Path, f: Path, dst: str) -> str:
    """Destination object URL for local file ``f`` (found under ``src``)
    copied to ``dst``, following gsutil/gcloud storage naming rules."""
    if src.is_dir():
        return dst.rstrip("/") + "/" + f.relative_to(src).as_posix()
    if dst.endswith("/") or "/" not in dst.replace("gs://", "", 1):
        return dst.rstrip("/") + "/" + f.name
    return dst


def _bucket(url: str) -> str:
    return url.replace("gs://", "").split("/", 1)[0]


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        sys.stderr.write("usage: gcp_simulator.py <tool> [args...]\n")
        return 2
    tool, args = argv[0], argv[1:]
    sim = Simulator()
    if os.environ.get("SIM_QUIET") != "true":
        sys.stderr.write(f"\033[34m[MOCK {tool}]\033[0m {shlex.join(args)}\n")
    code, out, err = sim.run(tool, args)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess
    sys.exit(main())
