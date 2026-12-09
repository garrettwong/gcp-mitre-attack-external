#!/usr/bin/env python3
"""Render the simulation results as an SVG scorecard and summary.json.

Inputs (all optional; missing inputs render as zeros):
  logs/coverage_tests.log    scorecard printed by run_coverage_tests.sh
  logs/audit_logs.json       audit events written by the simulator
  logs/control_results.json  expect_blocked / expect_allowed outcomes
  static/mitre/gcp-coverage-manifest.json  ATT&CK coverage model
"""

from __future__ import annotations

import json
import os
import re
import sys
from html import escape
from typing import Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import mitre_coverage  # noqa: E402  (path set up above)

ANSI = re.compile(r"\x1b\[[0-9;]*m")

COVERAGE_FIELDS = {
    "total": r"Total TTPs Evaluated\s*:\s*(\d+)",
    "ok": r"Scripts Executed OK\s*:\s*(\d+)",
    "errors": r"Execution Errors\s*:\s*(\d+)",
}


def parse_coverage(log_path: str = "logs/coverage_tests.log") -> Dict[str, object]:
    """Parse the run_coverage_tests.sh scorecard. Missing values default to 0."""
    stats: Dict[str, object] = {"total": 0, "ok": 0, "errors": 0, "success_rate": "0", "coverage": "0"}
    if not os.path.exists(log_path):
        return stats
    with open(log_path) as fh:
        content = ANSI.sub("", fh.read())
    for key, pattern in COVERAGE_FIELDS.items():
        m = re.search(pattern, content)
        if m:
            stats[key] = int(m.group(1))
    m = re.search(r"Execution Success Rate\s*:\s*([\d.]+)", content)
    if m:
        stats["success_rate"] = m.group(1)
    m = re.search(r"Actual Covered TTPs\s*:\s*([\d.]+)", content)
    if m:
        stats["coverage"] = m.group(1)
    return stats


def classify_project(command: str, current: str) -> str:
    """Attribute an audit event to the default or the secure project."""
    m = re.search(r"--project[= ](\S+)", command)
    target = m.group(1) if m else current
    return "Secure (Hardened)" if "secure" in target else "Default (Vulnerable)"


def parse_audit(log_path: str = "logs/audit_logs.json") -> Tuple[Dict[str, int], Dict[str, int]]:
    tools: Dict[str, int] = {}
    projects = {"Default (Vulnerable)": 0, "Secure (Hardened)": 0}
    if not os.path.exists(log_path):
        return tools, projects
    with open(log_path) as fh:
        for line in fh:
            try:
                data = json.loads(line)
            except ValueError:
                continue
            tool = data.get("tool", "unknown")
            tools[tool] = tools.get(tool, 0) + 1
            if "SUCCESS" not in data.get("status", ""):
                continue
            project = data.get("project") or ""
            label = classify_project(data.get("command", ""), project)
            projects[label] += 1
    return tools, projects


def parse_controls(path: str = "logs/control_results.json") -> Dict[str, object]:
    results: List[dict] = []
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                try:
                    results.append(json.loads(line))
                except ValueError:
                    continue
    passed = sum(1 for r in results if r.get("verdict") == "PASS")
    blocked = sum(1 for r in results if r.get("observed") == "BLOCKED" and r.get("expected") == "BLOCKED")
    return {"total": len(results), "passed": passed, "failed": len(results) - passed,
            "blocked_attacks": blocked, "results": results}


def generate_svg(coverage: Dict[str, object], audit_tools: Dict[str, int], audit_projects: Dict[str, int],
                 controls: Optional[Dict[str, object]] = None, manifest_summary: Optional[Dict[str, object]] = None,
                 out_path: str = "visual_results.svg") -> str:
    BLUE, GREEN, YELLOW, RED = "#4285F4", "#34a853", "#fbbc05", "#ea4335"
    TEXT, MUTED, CARD_BG = "#202124", "#5f6368", "#f8f9fa"
    controls = controls or {"total": 0, "passed": 0, "blocked_attacks": 0}
    manifest_summary = manifest_summary or {"total": 0, "covered": 0, "coverage_percent": 0}

    def card(x: int, title: str, value: str, color: str) -> str:
        return (f'<g transform="translate({x}, 80)"><rect width="180" height="100" fill="{CARD_BG}" rx="8" stroke="#e0e0e0"/>'
                f'<text x="16" y="30" font-family="Arial" font-size="13" fill="{MUTED}">{escape(title)}</text>'
                f'<text x="16" y="75" font-family="Arial" font-size="36" font-weight="bold" fill="{color}">{escape(value)}</text></g>')

    parts = [
        '<svg width="800" height="560" viewBox="0 0 800 560" xmlns="http://www.w3.org/2000/svg">',
        '<rect width="800" height="560" fill="#ffffff"/>',
        f'<rect width="800" height="60" fill="{BLUE}"/>',
        '<text x="20" y="40" font-family="Arial, sans-serif" font-size="24" font-weight="bold" fill="white">GCP MITRE ATT&amp;CK Dashboard</text>',
        '<text x="780" y="40" font-family="Arial, sans-serif" font-size="14" fill="white" text-anchor="end">Status: Simulated</text>',
        card(20, "SCRIPTS RUN", str(coverage["total"]), TEXT),
        card(215, "SUCCESS RATE", f"{coverage['success_rate']}%", GREEN),
        card(410, "ATT&CK COVERAGE", f"{manifest_summary['coverage_percent']}%", BLUE),
        card(605, "CONTROLS PASSED", f"{controls['passed']}/{controls['total']}",
             GREEN if controls["passed"] == controls["total"] else RED),
        '<g transform="translate(20, 210)">',
        f'<text x="0" y="20" font-family="Arial" font-size="18" font-weight="bold" fill="{TEXT}">TTP Executions by GCP Project</text>',
    ]
    total_proj = sum(audit_projects.values()) or 1
    def_width = audit_projects["Default (Vulnerable)"] / total_proj * 760
    sec_width = audit_projects["Secure (Hardened)"] / total_proj * 760
    parts += [
        f'<text x="0" y="55" font-family="Arial" font-size="14" fill="{TEXT}">Default Project: '
        f'<tspan font-weight="bold" fill="{RED}">{audit_projects["Default (Vulnerable)"]} operations</tspan></text>',
        f'<text x="760" y="55" font-family="Arial" font-size="14" fill="{TEXT}" text-anchor="end">Secure Project: '
        f'<tspan font-weight="bold" fill="{GREEN}">{audit_projects["Secure (Hardened)"]} operations</tspan></text>',
        f'<rect x="0" y="70" width="{def_width:.1f}" height="40" fill="{RED}" rx="4" stroke="white" stroke-width="2"/>',
        f'<rect x="{def_width:.1f}" y="70" width="{sec_width:.1f}" height="40" fill="{GREEN}" rx="4" stroke="white" stroke-width="2"/>',
        '</g>',
        '<g transform="translate(20, 360)">',
        f'<text x="0" y="20" font-family="Arial" font-size="18" font-weight="bold" fill="{TEXT}">Audit Activity by Tool</text>',
    ]
    y = 45
    max_count = max(audit_tools.values()) if audit_tools else 1
    for tool, count in sorted(audit_tools.items(), key=lambda kv: kv[1], reverse=True)[:4]:
        width = count / max_count * 600
        parts += [
            f'<text x="0" y="{y + 15}" font-family="Arial" font-size="14" fill="{TEXT}">{escape(tool)}</text>',
            f'<rect x="100" y="{y}" width="{width:.1f}" height="20" fill="{YELLOW}" rx="4"/>',
            f'<text x="{100 + width + 10:.1f}" y="{y + 15}" font-family="Arial" font-size="14" fill="{MUTED}">{count}</text>',
        ]
        y += 30
    parts += [
        '</g>',
        f'<text x="400" y="540" font-family="Arial" font-size="12" fill="{MUTED}" text-anchor="middle">'
        f'{manifest_summary["covered"]}/{manifest_summary["total"]} ATT&amp;CK IaaS techniques detected; '
        f'{controls["blocked_attacks"]} attack steps blocked by preventive controls</text>',
        '</svg>',
    ]
    svg = "\n".join(parts) + "\n"
    with open(out_path, "w") as fh:
        fh.write(svg)
    return svg


def main(out_svg: str = "visual_results.svg", out_summary: str = "summary.json") -> Dict[str, object]:
    cov = parse_coverage()
    audit_tools, audit_projects = parse_audit()
    controls = parse_controls()
    manifest_summary = mitre_coverage.summarize(mitre_coverage.load_manifest())
    generate_svg(cov, audit_tools, audit_projects, controls, manifest_summary, out_svg)
    print(f"Dashboard saved to {out_svg}")
    summary = {
        "status": "Success" if cov["errors"] == 0 and controls["failed"] == 0 else "Failures",
        "metrics": cov,
        "attack_coverage": {k: manifest_summary[k] for k in ("total", "covered", "coverage_percent",
                                                             "prevent_and_detect", "scc_detected", "with_org_policy")},
        "controls": {k: controls[k] for k in ("total", "passed", "failed", "blocked_attacks")},
        "projects_segmentation": audit_projects,
        "audit_summary": audit_tools,
        "image_file": out_svg,
    }
    with open(out_summary, "w") as fh:
        json.dump(summary, fh, indent=2)
    return summary


if __name__ == "__main__":  # pragma: no cover
    main()
