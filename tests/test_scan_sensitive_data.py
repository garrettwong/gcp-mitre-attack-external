"""scripts/scan_sensitive_data.py: the sensitive-data prerequisite scan.

Secret-shaped fixtures are assembled at runtime so no token-like literal is
committed (and GitHub push protection never sees one)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

import scan_sensitive_data as ssd
from conftest import ROOT

A36 = "A" * 36
SECRET_SAMPLES = {
    "gcp-service-account-key": '"private_key": "' + "-----BEGIN " + 'PRIVATE KEY-----\\nMIIE"',
    "private-key-block": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "gcp-service-account-key-id": '"private_key_id": "' + "ab" * 20 + '"',
    "google-api-key": "key=" + "AI" + "za" + "B" * 35,
    "google-oauth-access-token": "Bearer " + "ya" + "29." + "x" * 30,
    "google-oauth-refresh-token": "1/" + "/0" + "r" * 40,
    "google-oauth-client-secret": "GOC" + "SPX-" + "s" * 28,
    "github-token": "gh" + "p_" + A36,
    "aws-access-key-id": "AK" + "IA" + "Q" * 16,
    "slack-token": "xo" + "xb-" + "1234567890-abcdef",
}
GCP_SAMPLES = {
    "gcp-project-number": ["name: projects/" + "4" * 12 + "/sources/x", '"projectNumber": "' + "4" * 12 + '"',
                           "4" * 12 + "-compute@developer.gserviceaccount.com", "service-" + "4" * 12 + "@gs-project-accounts"],
    "gcp-organization-id": ["organizations/" + "1" * 12, 'export ORG_ID="' + "1" * 12 + '"', "--organization " + "1" * 12],
    "gcp-folder-id": ["folders/" + "7" * 12],
    "gcp-project-id": ['PROJECT_ID="acme-prod-7"', 'PROJECT_SECURE="${PROJECT_SECURE:-acme-prod-7}"',
                       "PROJECT_ID: 'acme-prod-7'", "gcloud x --project acme-prod-7", "--project=acme-prod-7",
                       "gcloud config set project acme-prod-7", "projects/acme-prod-7/zones/z",
                       '"project_id": "acme-prod-7"', "sa@acme-prod-7.iam.gserviceaccount.com"],
}


def scan(line: str, allow: ssd.Allowlist = None):
    return ssd.scan_text(line, "f.txt", allow or ssd.Allowlist())


# ---------------------------------------------------------------------------
# The repository itself
# ---------------------------------------------------------------------------

def test_repository_is_clean(capsys):
    assert ssd.main([]) == 0
    assert "0 secret(s), 0 GCP identifier(s) found" in capsys.readouterr().out


def test_allowlist_file_is_valid_and_only_lists_existing_paths():
    data = json.loads(ssd.DEFAULT_ALLOWLIST.read_text())
    assert set(data) >= {"paths", "project_ids", "project_id_patterns", "numbers", "values", "value_patterns"}
    for pattern in data["paths"]:
        assert list(ROOT.glob(pattern)), f"allowlisted path matches nothing: {pattern}"
    assert all(isinstance(n, str) for n in data["numbers"])


def test_workflow_makes_scan_a_prerequisite():
    tests = (ROOT / ".github/workflows/tests.yml").read_text()
    assert "uses: ./.github/workflows/sensitive-data-scan.yml" in tests
    # Every other job waits for the scan (however many jobs there are).
    jobs_section = tests.split("\njobs:\n", 1)[1]
    jobs = re.split(r"^  ([A-Za-z0-9_-]+):\n", jobs_section, flags=re.M)[1:]
    jobs = dict(zip(jobs[::2], jobs[1::2]))
    assert "sensitive-data" in jobs and len(jobs) >= 3
    ungated = [name for name, body in jobs.items()
               if name != "sensitive-data" and not re.search(r"^    needs: .*sensitive-data", body, re.M)]
    assert not ungated, f"jobs that do not wait for the sensitive-data scan: {ungated}"
    scan_wf = (ROOT / ".github/workflows/sensitive-data-scan.yml").read_text()
    assert "workflow_call" in scan_wf and "scripts/scan_sensitive_data.py" in scan_wf
    assert "sha256sum --check" in scan_wf and "--config .gitleaks.toml" in scan_wf


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rule,line", sorted(SECRET_SAMPLES.items()))
def test_detects_secret(rule, line):
    findings = scan(line)
    assert findings[0].rule == rule  # a full key also matches private-key-block
    assert all(f.category == "secret" for f in findings)


@pytest.mark.parametrize("rule,line", [(r, l) for r, lines in sorted(GCP_SAMPLES.items()) for l in lines])
def test_detects_gcp_identifier(rule, line):
    findings = scan(line)
    assert rule in [f.rule for f in findings], findings
    assert all(f.category == "gcp-identifier" for f in findings)


@pytest.mark.parametrize("line", [
    "projects/[PROJECT_NUMBER]/sources/[SCC_SOURCE_ID_1]",
    "organizations/[ORG_ID]", 'PROJECT_ID="${PROJECT_SECURE}"', "--project=${PROJECT_ID}",
    '--project "$PROJECT_ID"', "sa@[PROJECT_ID].iam.gserviceaccount.com", "folders/12345",
    "PROJECT_SECURE: common.sh asks gcloud", "projects/_/buckets/b", "AIza-SIMULATION-KEY",
])
def test_placeholders_and_prose_are_not_flagged(line):
    assert scan(line) == []


def test_secret_values_are_redacted_in_output():
    finding = scan(SECRET_SAMPLES["github-token"])[0]
    out = finding.redacted()
    assert A36 not in out and out.startswith("f.txt:1: [secret] github-token: ghp_")
    assert scan("x\n" + SECRET_SAMPLES["private-key-block"])[0].line == 2
    short = ssd.Finding("f", 1, "r", "secret", "abc").redacted()
    assert short.endswith(": …")
    ident = scan("folders/" + "7" * 12)[0].redacted()
    assert ident.endswith("7" * 12)  # identifiers are shown in full so they can be fixed


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

def test_allowlist_exceptions():
    allow = ssd.Allowlist({
        "project_ids": ["acme-prod-7"], "project_id_patterns": ["^demo-"],
        "numbers": [444444444444], "values": [SECRET_SAMPLES["slack-token"].split()[-1]],
        "value_patterns": ["^ya29\\.x+$"], "paths": ["fixtures/*.json"],
    })
    assert scan("--project=acme-prod-7", allow) == []
    assert scan("--project=demo-thing", allow) == []
    assert scan("projects/444444444444/x", allow) == []
    assert scan(SECRET_SAMPLES["slack-token"], allow) == []
    assert scan(SECRET_SAMPLES["google-oauth-access-token"], allow) == []
    assert [f.rule for f in scan("--project=other-proj", allow)] == ["gcp-project-id"]
    assert allow.path_allowed("fixtures/a.json") and not allow.path_allowed("src/a.json")


def test_inline_exception():
    assert scan('PROJECT_ID="acme-prod-7"  # sensitive-scan: allow') == []


def test_allowlist_load(tmp_path):
    assert ssd.Allowlist.load(tmp_path / "missing.json").numbers == set()
    assert ssd.Allowlist.load(None).paths == []
    (tmp_path / "a.json").write_text('{"numbers": ["1"]}')
    assert ssd.Allowlist.load(tmp_path / "a.json").numbers == {"1"}


# ---------------------------------------------------------------------------
# File handling and CLI
# ---------------------------------------------------------------------------

def test_scan_paths_skips_allowlisted_binary_large_and_missing(tmp_path, monkeypatch):
    (tmp_path / "leak.sh").write_text('PROJECT_ID="acme-prod-7"\n')
    (tmp_path / "ok.json").write_text('{"project_id": "acme-prod-7"}')
    (tmp_path / "bin.dat").write_bytes(b"\0\1" + b"folders/777777777777")
    (tmp_path / "big.txt").write_text("folders/777777777777 " + "x" * 100)
    monkeypatch.setattr(ssd, "MAX_BYTES", 64)
    allow = ssd.Allowlist({"paths": ["ok.json"]})
    paths = [tmp_path / n for n in ("leak.sh", "ok.json", "bin.dat", "big.txt", "missing.txt")]
    findings = ssd.scan_paths(paths, tmp_path, allow)
    assert [(f.path, f.rule) for f in findings] == [("leak.sh", "gcp-project-id")]
    outside = ssd.scan_paths([tmp_path / "leak.sh"], tmp_path / "elsewhere", ssd.Allowlist())
    assert outside[0].path.endswith("leak.sh")


def test_tracked_files_falls_back_without_git(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")

    def boom(*a, **k):
        raise subprocess.CalledProcessError(128, "git")
    monkeypatch.setattr(ssd.subprocess, "run", boom)
    assert ssd.tracked_files(tmp_path) == [tmp_path / "a.txt"]


def test_cli_reports_findings(tmp_path, capsys):
    (tmp_path / "x.sh").write_text('PROJECT_ID="acme-prod-7"\n' + SECRET_SAMPLES["github-token"] + "\n")
    rc = ssd.main(["--root", str(tmp_path), "--allowlist", str(tmp_path / "none.json"), "x.sh"])
    out = capsys.readouterr()
    assert rc == 1
    assert "1 secret(s), 1 GCP identifier(s) found" in out.out
    assert "x.sh:1: [gcp-identifier] gcp-project-id: acme-prod-7" in out.err
    assert "sensitive-scan: allow" in out.err and A36 not in out.err
    assert ssd.main(["--root", str(tmp_path), "--allowlist", str(tmp_path / "none.json"),
                     str(tmp_path / "missing.sh")]) == 0
