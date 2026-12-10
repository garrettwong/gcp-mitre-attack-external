#!/usr/bin/env python3
"""Scan the repository for secrets and real Google Cloud identifiers.

    scan_sensitive_data.py [--allowlist FILE] [PATH ...]   tracked files (default) or PATHs
    scan_sensitive_data.py --staged                        what is about to be committed
    scan_sensitive_data.py --history                       every file version on every ref
    scan_sensitive_data.py --history --update-baseline     accept what history holds today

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

History mode reads every blob reachable from any ref (fetch PR refs first
to include them) through one ``git cat-file --batch`` process. Values that
were committed in the past and are already public cannot be un-published by
deleting them, so they are recorded in a baseline
(.github/sensitive-data-history-baseline.json) as SHA-256 hashes, which
keeps the values themselves out of the tree. History mode fails only on
findings that are not in the baseline.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = ROOT / ".github" / "sensitive-data-allowlist.json"
DEFAULT_BASELINE = ROOT / ".github" / "sensitive-data-history-baseline.json"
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


# ---------------------------------------------------------------------------
# Git object scanning (staged changes and full history)
# ---------------------------------------------------------------------------

def _git(root: Path, *args: str, stdin: Optional[bytes] = None) -> bytes:
    return subprocess.run(["git", *args], cwd=root, input=stdin, capture_output=True, check=True).stdout


def read_blobs(root: Path, objects: Sequence[Tuple[str, str]]) -> Iterator[Tuple[str, str, bytes]]:
    """(sha, path, content) for each (sha, path), read through a single
    ``git cat-file --batch`` process."""
    if not objects:
        return
    proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=root, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for sha, path in objects:
            proc.stdin.write(sha.encode() + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3:
                continue  # "<sha> missing": nothing else to read
            # Always consume the object (and its trailing newline), even
            # when it is not a blob, so the next read stays in sync.
            data = proc.stdout.read(int(header[2]))
            proc.stdout.read(1)
            if header[1] == b"blob":
                yield sha, path, data
    finally:
        proc.stdin.close()
        proc.stdout.close()
        proc.wait()


def history_objects(root: Path) -> List[Tuple[str, str]]:
    """Every distinct blob reachable from any ref, with one path it had."""
    listing = _git(root, "rev-list", "--all", "--objects")
    candidates = [line.split(" ", 1) for line in listing.decode("utf-8", "replace").splitlines() if " " in line]
    if not candidates:
        return []
    types = _git(root, "cat-file", "--batch-check=%(objecttype) %(objectname)",
                 stdin="\n".join(sha for sha, _ in candidates).encode() + b"\n").decode().splitlines()
    blobs = {line.split()[1] for line in types if line.startswith("blob ")}
    seen: Dict[str, str] = {}
    for sha, path in candidates:
        if sha in blobs and sha not in seen:
            seen[sha] = path
    return sorted(seen.items(), key=lambda kv: kv[1])


def staged_objects(root: Path) -> List[Tuple[str, str]]:
    """Blobs staged for the next commit (added, copied, modified, renamed)."""
    names = _git(root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR").decode().split("\0")
    names = [n for n in names if n]
    if not names:
        return []
    out: List[Tuple[str, str]] = []
    for line in _git(root, "ls-files", "--stage", "-z", "--", *names).decode().split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            out.append((meta.split()[1], path))
    return out


def scan_objects(root: Path, objects: Sequence[Tuple[str, str]], allow: Allowlist) -> List[Finding]:
    findings: List[Finding] = []
    for _sha, path, data in read_blobs(root, objects):
        if allow.path_allowed(path) or len(data) > MAX_BYTES or b"\0" in data[:8192]:
            continue
        findings.extend(scan_text(data.decode("utf-8", errors="replace"), path, allow))
    return findings


def finding_hash(f: Finding) -> str:
    return hashlib.sha256(f"{f.rule}:{f.value}".encode()).hexdigest()


def load_baseline(path: Path) -> Set[str]:
    if not path.exists():
        return set()
    return set(json.loads(path.read_text()).get("sha256", []))


def write_baseline(path: Path, findings: Iterable[Finding]) -> int:
    hashes = sorted({finding_hash(f) for f in findings})
    path.write_text(json.dumps({
        "_comment": [
            "SHA-256 of '<rule>:<value>' for sensitive values that are already in this repository's",
            "public git history. Deleting them from new commits cannot un-publish them, so the history",
            "scan (scripts/scan_sensitive_data.py --history) accepts these and fails on anything new.",
            "Regenerate with: scripts/scan_sensitive_data.py --history --update-baseline",
        ],
        "sha256": hashes,
    }, indent=2) + "\n")
    return len(hashes)


def _report(findings: List[Finding]) -> None:
    unique: Dict[Tuple[str, str], Finding] = {}
    for f in findings:
        unique.setdefault((f.rule, f.value), f)
    for f in unique.values():
        print(f.redacted(), file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    ap.add_argument("--root", type=Path, default=ROOT)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan the changes staged for commit")
    mode.add_argument("--history", action="store_true", help="scan every file version on every ref")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE,
                    help="history findings already public (hashed); only new ones fail")
    ap.add_argument("--update-baseline", action="store_true",
                    help="with --history: record today's history findings in the baseline")
    ap.add_argument("paths", nargs="*", type=Path)
    args = ap.parse_args(list(argv) if argv is not None else None)
    if args.update_baseline and not args.history:
        ap.error("--update-baseline requires --history")

    allow = Allowlist.load(args.allowlist)
    hint = (f"Replace real values with placeholders, or (for test data only) add an exception to "
            f"{DEFAULT_ALLOWLIST.relative_to(ROOT)} or mark the line with '{INLINE_ALLOW}'.")
    if args.staged:
        objects = staged_objects(args.root)
        findings = scan_objects(args.root, objects, allow)
        _report(findings)
        secrets = sum(f.category == "secret" for f in findings)
        print(f"scanned {len(objects)} staged file(s): {secrets} secret(s), "
              f"{len(findings) - secrets} GCP identifier(s) found")
        if findings:
            print(hint, file=sys.stderr)
        return 1 if findings else 0
    if args.history:
        objects = history_objects(args.root)
        findings = scan_objects(args.root, objects, allow)
        if args.update_baseline:
            n = write_baseline(args.baseline, findings)
            print(f"wrote {n} known finding(s) to {args.baseline}")
            return 0
        known = load_baseline(args.baseline)
        new = [f for f in findings if finding_hash(f) not in known]
        _report(new)
        n_known = len({(f.rule, f.value) for f in findings} - {(f.rule, f.value) for f in new})
        print(f"scanned {len(objects)} file version(s) in history: {len({(f.rule, f.value) for f in new})} new "
              f"finding(s), {n_known} already public (baselined)")
        if new:
            print("New sensitive values in git history. Rotate any secret first; then remove it from history "
                  "(git filter-repo) or, if it is already public and harmless, run --history --update-baseline.",
                  file=sys.stderr)
        return 1 if new else 0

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
