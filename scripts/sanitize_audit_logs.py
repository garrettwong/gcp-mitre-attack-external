#!/usr/bin/env python3
"""Sanitize the sample Cloud Audit Log / SCC exports in gcp-audit-logs/.

    sanitize_audit_logs.py [--check] [FILE ...]

Rewrites identifying data in place: organization / project / folder /
access-policy / SCC-source numbers, project IDs, service account and
instance IDs, public IP addresses, key identifiers, VPC-SC tokens, people's
names and external URLs. Replacements are placeholders (``[ORG_ID]``,
``[PROJECT_ID_2]``) or RFC 5737 documentation addresses, applied
consistently, so the same original value always becomes the same
placeholder and the samples stay internally coherent.

Substitution is done on the raw text, so the original formatting is kept,
and every file must still parse as JSON afterwards. The tool is idempotent.

``--check`` rewrites nothing; it exits 1 and lists anything that still
looks identifying (see ``find_leaks``). The test suite runs it.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT / "gcp-audit-logs"

# Values already sanitized, or deliberately generic.
PLACEHOLDER = re.compile(r"^\[[A-Z0-9_]+\]$")
ALLOWED_EMAIL_DOMAINS = ("domain.com", "example.com")
ALLOWED_EMAIL_SUFFIX = re.compile(r"@\[PROJECT_ID(_\d+)?\]\.iam\.gserviceaccount\.com$")

# Names of people / companies found in the original exports, stored as
# SHA-256 digests so the names themselves never appear in the repository.
# Any token (letters, digits, hyphens) whose digest matches is replaced.
# Add one with:  python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' NAME
LITERAL_HASHES: Dict[str, str] = {
    "88444f53060c5a48c9319764e4ee0da7fd363a812ca4523975e2641d6813778f": "user1",
    "16fe966d4674242f5ddff3d02e2372f042d9e15d638a4f4a0204d544f170ff45": "fldr-dev-2",
    "9c4007ad8d863da2a07920b6b7692d56fd84c62794974b8f8ca892b2b405cd59": "instance-5",
    "1b4d8f9cb770fe66ffc5cacfe19695578ee43a0a38bb2e99b1df74a2e6a9cbc7": "forseti-scanner",
    "dac7d20915f6e994be40630e715ce51bdd2f58df0b29176419dfef7923718576": "[ACCOUNT_ID]",
    "89f3d9aae4e6206423e31545278914c65436d415e93a668da02a52a828279f0a": "[ACCOUNT_NAME]",
    # Synthetic entry exercised by tests/test_audit_log_samples.py.
    "605912658d2486ef1c1e31142dc101138b665690f4b71030e1e272a635dbdd25": "user0",
}
TOKEN = re.compile(r"(?<![A-Za-z0-9-])[A-Za-z0-9][A-Za-z0-9-]*(?![A-Za-z0-9-])")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def replace_hashed_literals(text: str) -> str:
    return TOKEN.sub(lambda m: LITERAL_HASHES.get(_digest(m.group(0)), m.group(0)), text)


# Opaque tokens that encode internal identifiers.
TOKEN_KEYS = ("vpcServiceControlsUniqueId", "reason")
NUMERIC_ID_KEYS = ("instance_id", "targetId", "subnetworkId", "id", "unique_id")
PROJECT_ID_KEYS = ("projectId", "project", "project_identifier", "projectDisplayName")

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not any(addr in n for n in DOC_NETS)


class Sanitizer:
    """Holds the value -> placeholder mappings shared across all files."""

    def __init__(self) -> None:
        self.maps: Dict[str, Dict[str, str]] = {}

    def placeholder(self, kind: str, value: str) -> str:
        table = self.maps.setdefault(kind, {})
        if value not in table:
            n = len(table) + 1
            if kind in ("ORG_ID", "ACCESS_POLICY_ID") and n == 1:
                table[value] = f"[{kind}]"
            elif kind == "PROJECT_ID":
                # The exports already use a bare [PROJECT_ID]; number the rest from 2.
                table[value] = f"[{kind}_{n + 1}]"
            else:
                table[value] = f"[{kind}_{n}]"
        return table[value]

    def ip(self, value: str) -> str:
        table = self.maps.setdefault("IP", {})
        if value not in table:
            n = len(table)
            net = DOC_NETS[(n // 250) % len(DOC_NETS)]
            table[value] = str(net.network_address + 1 + n % 250)
        return table[value]

    # -- discovery: literal values to replace, found by JSON key -----------
    def collect(self, obj, literals: Dict[str, str]) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(val, (dict, list)):
                    self.collect(val, literals)
                    continue
                sval = str(val)
                if not sval or PLACEHOLDER.match(sval):
                    continue
                if key in PROJECT_ID_KEYS and re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", sval):
                    literals[sval] = self.placeholder("PROJECT_ID", sval)
                elif key in NUMERIC_ID_KEYS and re.fullmatch(r"\d{10,}", sval):
                    literals[sval] = self.placeholder("RESOURCE_ID", sval)
                elif key == "private_key_identifier" and re.fullmatch(r"[0-9a-f]{40}", sval):
                    literals[sval] = "[PRIVATE_KEY_ID]"
                    literals[sval[:12]] = "[PRIVATE_KEY_ID_PREFIX]"
                elif key in TOKEN_KEYS and len(sval) >= 16 and re.fullmatch(r"[A-Za-z0-9_-]+", sval):
                    literals[sval] = "[REDACTED_TOKEN]"
                elif key == "resourceContainer" and sval.startswith("projects/"):
                    pid = sval.split("/", 1)[1]
                    if not PLACEHOLDER.match(pid):
                        literals[pid] = self.placeholder("PROJECT_ID", pid)
        elif isinstance(obj, list):
            for item in obj:
                self.collect(item, literals)

    # -- rewriting -----------------------------------------------------------
    def rewrite(self, text: str) -> str:
        literals: Dict[str, str] = {}
        self.collect(json.loads(text), literals)
        # Longest first, so a value is replaced before any of its prefixes.
        for value in sorted(literals, key=len, reverse=True):
            text = re.sub(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", lambda _m, v=value: literals[v], text)

        def numbered(kind: str):
            return lambda m: m.group(1) + self.placeholder(kind, m.group(2))

        rules: List[Tuple[str, object]] = [
            (r"(organizations/)(\d{6,})", lambda m: m.group(1) + self.placeholder("ORG_ID", m.group(2))),
            (r"(projects/)(\d{6,})", lambda m: m.group(1) + "[PROJECT_NUMBER]"),
            (r"(folders/)(\d{6,})", numbered("FOLDER_ID")),
            (r"(accessPolicies/)(\d{6,})", lambda m: m.group(1) + self.placeholder("ACCESS_POLICY_ID", m.group(2))),
            (r"(sources/)(\d{6,})", numbered("SCC_SOURCE_ID")),
            (r"(serviceAccounts/|configvalue=)(\d{15,})", numbered("SA_UNIQUE_ID")),
            (r"(/instance/|/operations/)(\d{10,})", numbered("RESOURCE_ID")),
            (r'("(?:customerOrganizationNumber|organizationId)": ")(\d{6,})', lambda m: m.group(1) + "[ORG_ID]"),
            (r'("projectNumber": ")(\d{6,})', lambda m: m.group(1) + "[PROJECT_NUMBER]"),
            # Console deep links embed log queries full of identifiers.
            (r"(https://console\.cloud\.google\.com/)[^\"\s]*", lambda m: m.group(1) + "logs/query;query=[REDACTED]"),
            # Repositories where a credential leaked.
            (r"(https://github\.com/)[^/\"\s]+/[^/\"\s]+/blob/[0-9a-f]{40}/",
             lambda m: m.group(1) + "example-org/example-repo/blob/[COMMIT_SHA]/"),
        ]
        text = replace_hashed_literals(text)
        for pattern, repl in rules:
            text = re.sub(pattern, repl, text)
        text = IPV4.sub(lambda m: self.ip(m.group(1)) if _is_public(m.group(1)) else m.group(1), text)
        return text


# ---------------------------------------------------------------------------
# Leak detection (used by --check and the tests)
# ---------------------------------------------------------------------------

LEAK_PATTERNS: Sequence[Tuple[str, re.Pattern]] = (
    ("organization number", re.compile(r"organizations/\d{6,}")),
    ("project number", re.compile(r"projects/\d{6,}|\"projectNumber\": \"\d")),
    ("folder number", re.compile(r"folders/\d{6,}")),
    ("access policy number", re.compile(r"accessPolicies/\d{6,}")),
    ("SCC source number", re.compile(r"sources/\d{6,}")),
    ("service account unique ID", re.compile(r"serviceAccounts/\d{15,}|\"unique_id\": \"\d")),
    ("numeric resource ID", re.compile(r"\"(?:instance_id|targetId|subnetworkId|id)\": \"\d{10,}\"|/instance/\d{10,}")),
    ("key identifier", re.compile(r"\b[0-9a-f]{40}\b")),
    ("console deep link", re.compile(r"console\.cloud\.google\.com/(?!logs/query;query=\[REDACTED\])")),
    ("external repository", re.compile(r"github\.com/(?!example-org/)")),
)


def find_leaks(text: str) -> List[str]:
    leaks = [f"{label}: {m.group(0)}" for label, rx in LEAK_PATTERNS for m in rx.finditer(text)]
    for m in IPV4.finditer(text):
        if _is_public(m.group(1)):
            leaks.append(f"public IP address: {m.group(1)}")
    for m in re.finditer(r"[A-Za-z0-9._%+\[\]-]+@[A-Za-z0-9.\[\]_-]+\.[a-z]{2,}", text):
        email = m.group(0)
        if not (email.endswith(tuple("@" + d for d in ALLOWED_EMAIL_DOMAINS)) or ALLOWED_EMAIL_SUFFIX.search(email)):
            leaks.append(f"email address: {email}")
    for m in TOKEN.finditer(text):
        if _digest(m.group(0)) in LITERAL_HASHES:
            leaks.append(f"known identifier (sha256 {_digest(m.group(0))[:12]})")
    return leaks


def default_files() -> List[Path]:
    return sorted(LOG_DIR.glob("*.log"))


def main(argv: Iterable[str] = ()) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="report leaks, change nothing")
    ap.add_argument("files", nargs="*", type=Path)
    args = ap.parse_args(list(argv))
    files = args.files or default_files()

    if args.check:
        problems = 0
        for path in files:
            for leak in find_leaks(path.read_text()):
                print(f"{path}: {leak}", file=sys.stderr)
                problems += 1
        print(f"checked {len(files)} file(s): {problems} potential leak(s)")
        return 1 if problems else 0

    sanitizer = Sanitizer()
    for path in files:
        original = path.read_text()
        cleaned = sanitizer.rewrite(original)
        json.loads(cleaned)  # must remain valid JSON
        if cleaned != original:
            path.write_text(cleaned)
            print(f"sanitized {path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
