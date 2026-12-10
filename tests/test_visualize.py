"""Dashboard rendering (visualize.py)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import mitre_coverage
import visualize

SCORECARD = """\x1b[32m========\x1b[0m
Total TTPs Evaluated  : 104
Scripts Executed OK   : 103
Execution Errors      : 1
Execution Success Rate : \x1b[31m99%\x1b[0m (failed: T1530_x.sh)
Techniques detected    : 104/104 (SCC finding or custom detection)
"""


def write_jsonl(path: Path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows) + "garbage line\n")


def test_parse_coverage(tmp_path):
    log = tmp_path / "c.log"
    log.write_text(SCORECARD)
    assert visualize.parse_coverage(str(log)) == {
        "total": 104, "ok": 103, "errors": 1, "success_rate": "99"}


def test_parse_coverage_missing_or_partial(tmp_path):
    assert visualize.parse_coverage(str(tmp_path / "none.log"))["total"] == 0
    log = tmp_path / "p.log"
    log.write_text("Total TTPs Evaluated  : 7\n")
    stats = visualize.parse_coverage(str(log))
    assert stats["total"] == 7 and stats["ok"] == 0


def test_parse_audit(tmp_path):
    log = tmp_path / "a.json"
    write_jsonl(log, [
        {"tool": "gcloud", "command": "compute instances list --project mitre-default", "status": "SUCCESS (SIMULATED)"},
        {"tool": "gcloud", "command": "compute instances list", "project": "mitre-secure", "status": "SUCCESS (SIMULATED)"},
        {"tool": "gsutil", "command": "ls", "project": "mitre-default-123", "status": "SUCCESS (SIMULATED)"},
        {"tool": "gcloud", "command": "x", "status": "DENIED (SIMULATED): nope"},
    ])
    tools, projects = visualize.parse_audit(str(log))
    assert tools == {"gcloud": 3, "gsutil": 1}
    assert projects == {"Default (Vulnerable)": 2, "Secure (Hardened)": 1}
    assert visualize.parse_audit(str(tmp_path / "none.json")) == ({}, {"Default (Vulnerable)": 0, "Secure (Hardened)": 0})


def test_classify_project():
    assert visualize.classify_project("x --project=mitre-secure-1", "") == "Secure (Hardened)"
    assert visualize.classify_project("x", "mitre-default") == "Default (Vulnerable)"


def test_parse_controls(tmp_path):
    path = tmp_path / "c.json"
    write_jsonl(path, [
        {"expected": "BLOCKED", "observed": "BLOCKED", "verdict": "PASS"},
        {"expected": "ALLOWED", "observed": "ALLOWED", "verdict": "PASS"},
        {"expected": "BLOCKED", "observed": "ALLOWED", "verdict": "FAIL"},
    ])
    c = visualize.parse_controls(str(path))
    assert (c["total"], c["passed"], c["failed"], c["blocked_attacks"]) == (3, 2, 1, 1)
    assert visualize.parse_controls(str(tmp_path / "none.json"))["total"] == 0


def test_generate_svg_is_well_formed(tmp_path):
    out = tmp_path / "d.svg"
    svg = visualize.generate_svg(
        {"total": 104, "ok": 104, "errors": 0, "success_rate": "100"},
        {"gcloud": 10, "gsutil": 3, "curl": 1, "ssh": 1, "bq": 1},
        {"Default (Vulnerable)": 4, "Secure (Hardened)": 12},
        {"total": 25, "passed": 25, "blocked_attacks": 9},
        {"total": 104, "detected": 104, "prevention_enforced": 63},
        str(out))
    root = ET.fromstring(out.read_text())
    assert root.tag.endswith("svg")
    assert svg == out.read_text()
    assert "25/25" in svg and "63/104" in svg and "9 attack steps blocked" in svg
    assert "ENFORCED PREVENTION" in svg and "104/104 ATT&amp;CK IaaS techniques with an alerting detection" in svg
    assert svg.count('fill="#fbbc05" rx="4"') == 4  # top four tools only


def test_generate_svg_defaults_and_failures(tmp_path):
    out = tmp_path / "d.svg"
    svg = visualize.generate_svg({"total": 0, "ok": 0, "errors": 0, "success_rate": "0"},
                                 {}, {"Default (Vulnerable)": 0, "Secure (Hardened)": 0}, out_path=str(out))
    ET.fromstring(svg)
    assert "0/0" in svg
    svg = visualize.generate_svg({"total": 1, "ok": 0, "errors": 1, "success_rate": "0"},
                                 {"<tool&>": 1}, {"Default (Vulnerable)": 1, "Secure (Hardened)": 0},
                                 {"total": 2, "passed": 1, "blocked_attacks": 0}, out_path=str(out))
    ET.fromstring(svg)  # tool names are escaped
    assert "#ea4335" in svg


@pytest.mark.parametrize("errors,failed,status", [(0, 0, "Success"), (1, 0, "Failures"), (0, 1, "Failures")])
def test_main(tmp_path, monkeypatch, errors, failed, status):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "coverage_tests.log").write_text(SCORECARD.replace("Execution Errors      : 1",
                                                                             f"Execution Errors      : {errors}"))
    write_jsonl(tmp_path / "logs" / "audit_logs.json", [{"tool": "gcloud", "command": "x", "status": "SUCCESS"}])
    write_jsonl(tmp_path / "logs" / "control_results.json",
                [{"expected": "BLOCKED", "observed": "BLOCKED", "verdict": "PASS"}]
                + [{"expected": "BLOCKED", "observed": "ALLOWED", "verdict": "FAIL"}] * failed)
    summary = visualize.main()
    assert summary["status"] == status
    assert json.loads((tmp_path / "summary.json").read_text()) == summary
    manifest = mitre_coverage.load_manifest()
    assert summary["attack_coverage"] == {k: v for k, v in mitre_coverage.summarize(manifest).items()
                                          if k in summary["attack_coverage"]}
    assert summary["attack_coverage"]["total"] == len(manifest["techniques"])
    assert (tmp_path / "visual_results.svg").exists()
