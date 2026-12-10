#!/usr/bin/env python3
"""Scan the repository for secrets and real Google Cloud identifiers.

    scan_sensitive_data.py [--allowlist FILE] [PATH ...]

Checks every git-tracked text file (or the given paths) for:

* secrets: service account private keys, private key blocks, Google API
  keys, OAuth access/refresh tokens and client secrets, service account key
  IDs, GitHub / AWS / Slack tokens;
* GCP identifiers: project IDs, project numbers, organization IDs, folder
  IDs and service account emails that point at a real project.

Placeholders (``[PROJECT_ID]``, ``${PROJECT_ID}``) never match. Known demo
and test values, files of test fixtures, and individual lines marked with
``sensitive-scan: allow`` are exempt via the allowlist
(.github/sensitive-data-allowlist.json). Exit status 1 when anything is
found. Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = ROOT / ".github" / "sensitive-data-allowlist.json"
INLINE_ALLOW = "sensitive-scan: allow"
MAX_BYTES = 5 * 1024 * 1024

# GCP project ID: 6-30 chars, lowercase letter first, no trailing hyphen.
PID = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str  # "secret" or "gcp-identifier"
    pattern: re.Pattern
    kind: str = "value"  # which allowlist the captured value is checked against


RULES: Sequence[Rule] = (
    # --- secrets ------------------------------------------------------------
    Rule("gcp-service-account-key", "secret", re.compile(r'"private_key"\s*:\s*"(-----BEGIN[^"]*)')),
    Rule("private-key-block", "secret", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)")),
    Rule("gcp-service-account-key-id", "secret", re.compile(r'"private_key_id"\s*:\s*"([0-9a-f]{40})"')),
    Rule("google-api-key", "secret", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])")),
    Rule("google-oauth-access-token", "secret", re.compile(r"\b(ya29\.[0-9A-Za-z_\-]{20,})")),
    Rule("google-oauth-refresh-token", "secret", re.compile(r"\b(1//0[0-9A-Za-z_\-]{30,})")),
    Rule("google-oauth-client-secret", "secret", re.compile(r"\b(GOCSPX-[0-9A-Za-z_\-]{20,})")),
    Rule("github-token", "secret", re.compile(r"\b((?:gh[pousr]_[0-9A-Za-z]{36})|(?:github_pat_[0-9A-Za-z_]{40,}))")),
    Rule("aws-access-key-id", "secret", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    Rule("slack-token", "secret", re.compile(r"\b(xox[abprs]-[0-9A-Za-z-]{10,})")),
    # --- GCP identifiers ----------------------------------------------------
    Rule("gcp-project-number", "gcp-identifier", re.compile(r"\bprojects/(\d{6,})\b"), "number"),
    Rule("gcp-project-number", "gcp-identifier", re.compile(r'"project_?[nN]umber"\s*:\s*"?(\d{6,})'), "number"),
    Rule("gcp-project-number", "gcp-identifier", re.compile(r"\b(\d{6,})-compute@developer\.gserviceaccount\.com"), "number"),
    Rule("gcp-project-number", "gcp-identifier", re.compile(r"\bservice-(\d{6,})@"), "number"),
    Rule("gcp-organization-id", "gcp-identifier", re.compile(r"\borganizations/(\d{6,})\b"), "number"),
    Rule("gcp-organization-id", "gcp-identifier", re.compile(r"\bORG_ID\s*[:=]\s*[\"']?(\d{6,})"), "number"),
    Rule("gcp-organization-id", "gcp-identifier", re.compile(r"--organization[= ][\"']?(\d{6,})"), "number"),
    Rule("gcp-folder-id", "gcp-identifier", re.compile(r"\bfolders/(\d{6,})\b"), "number"),
    Rule("gcp-project-id", "gcp-identifier",
         re.compile(rf"\bPROJECT(?:_[A-Z]+)*(?:\s*=\s*[\"']?|\s*:\s*[\"'])(?:\$\{{[A-Z_]+:-)?({PID})(?![a-z0-9-])"), "project"),
    Rule("gcp-project-id", "gcp-identifier", re.compile(rf"--project[= ][\"']?({PID})(?![a-z0-9-])"), "project"),
    Rule("gcp-project-id", "gcp-identifier", re.compile(rf"config set project [\"']?({PID})(?![a-z0-9-])"), "project"),
    Rule("gcp-project-id", "gcp-identifier", re.compile(rf"\bprojects/({PID})/"), "project"),
    Rule("gcp-project-id", "gcp-identifier", re.compile(rf'"project_?[iI]d"\s*:\s*"({PID})"'), "project"),
    Rule("gcp-project-id", "gcp-identifier", re.compile(rf"@({PID})\.iam\.gserviceaccount\.com"), "project"),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    category: str
    value: str

    def redacted(self) -> str:
        v = self.value
        shown = v if self.category == "gcp-identifier" else (v[:4] + "…" + v[-2:] if len(v) > 8 else "…")
        return f"{self.path}:{self.line}: [{self.category}] {self.rule}: {shown}"


class Allowlist:
    def __init__(self, data: Optional[Dict] = None):
        data = data or {}
        self.paths: List[str] = list(data.get("paths", []))
        self.project_ids = set(data.get("project_ids", []))
        self.project_id_patterns = [re.compile(p) for p in data.get("project_id_patterns", [])]
        self.numbers = set(str(n) for n in data.get("numbers", []))
        self.values = set(data.get("values", []))
        self.value_patterns = [re.compile(p) for p in data.get("value_patterns", [])]

    @classmethod
    def load(cls, path: Optional[Path]) -> "Allowlist":
        if path is None or not path.exists():
            return cls()
        return cls(json.loads(path.read_text()))

    def path_allowed(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, pat) for pat in self.paths)

    def value_allowed(self, kind: str, value: str) -> bool:
        if kind == "project":
            return value in self.project_ids or any(p.search(value) for p in self.project_id_patterns)
        if kind == "number":
            return value in self.numbers
        return value in self.values or any(p.search(value) for p in self.value_patterns)


def scan_text(text: str, rel: str, allow: Allowlist) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if INLINE_ALLOW in line:
            continue
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                value = m.group(1)
                if not allow.value_allowed(rule.kind, value):
                    findings.append(Finding(rel, lineno, rule.id, rule.category, value))
    return findings


def tracked_files(root: Path) -> List[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
        return [root / p for p in out.decode().split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def scan_paths(paths: Iterable[Path], root: Path, allow: Allowlist) -> List[Finding]:
    findings: List[Finding] = []
    for path in paths:
        try:
            rel = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = path.as_posix()
        if allow.path_allowed(rel) or not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            continue  # binary
        findings.extend(scan_text(data.decode("utf-8", errors="replace"), rel, allow))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("paths", nargs="*", type=Path)
    args = ap.parse_args(list(argv) if argv is not None else None)

    allow = Allowlist.load(args.allowlist)
    files = [p if p.is_absolute() else args.root / p for p in args.paths] or tracked_files(args.root)
    findings = scan_paths(files, args.root, allow)
    for f in findings:
        print(f.redacted(), file=sys.stderr)
    secrets = sum(f.category == "secret" for f in findings)
    print(f"scanned {len(files)} file(s): {secrets} secret(s), {len(findings) - secrets} GCP identifier(s) found")
    if findings:
        print(f"Replace real values with placeholders, or (for test data only) add an exception to "
              f"{DEFAULT_ALLOWLIST.relative_to(ROOT)} or mark the line with '{INLINE_ALLOW}'.", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
