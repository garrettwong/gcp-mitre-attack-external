"""Default-vs-secure demo scenarios: the same attack must succeed against the
default project and be stopped by the hardened project's controls."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import mitre_coverage
from conftest import BASH, ROOT, SCRIPTS, plain, read_jsonl, run_bash, sim_env

N_TECHNIQUES = len(mitre_coverage.load_manifest()["techniques"])

# (scenario, environment) -> the scripts that run, in order. Each project
# keeps its own simulator state, exactly as orchestrate.sh does.
ENVIRONMENTS = {
    "default": ["1a_default.sh", "1a.attack.sh", "2a_default.sh", "2a.attack.sh",
                "3a_default.sh", "3a.attack.sh", "4a_default.sh", "4a.attack.sh"],
    "secure": ["1b._secure.sh", "1b.attack.sh", "2b._secure.sh", "2b.attack.sh",
               "3b._secure.sh", "3b.attack.sh", "4b._secure.sh", "4b.attack.sh"],
}

EXPECTED_CONTROLS = {
    "default": [
        ("ALLOWED", "authenticate with leaked service account key"),
        ("ALLOWED", "read project IAM policy with the default service account (roles/editor)"),
        ("ALLOWED", "authenticate with leaked service account key"),
        ("ALLOWED", "disable OS Login project-wide"),
        ("ALLOWED", "add project-wide SSH key"),
        ("ALLOWED", "SSH to 203.0.113.10 with the planted key"),
        ("ALLOWED", "authenticate with leaked service account key"),
        ("ALLOWED", "list buckets in the project"),
        ("ALLOWED", "list sensitive bucket contents"),
        ("ALLOWED", "copy sensitive bucket to external bucket gs://exfiltrater-gcs"),
        ("ALLOWED", "authenticate with leaked service account key"),
        ("ALLOWED", "create VM in us-central1 with an external IP"),
    ],
    "secure": [
        ("BLOCKED", "create service account key (constraints/iam.disableServiceAccountKeyCreation)"),
        ("BLOCKED", "authenticate with a service account key"),
        ("BLOCKED", "authenticate with a service account key"),
        ("BLOCKED", "disable OS Login project-wide (constraints/compute.requireOsLogin)"),
        ("BLOCKED", "authenticate with a service account key"),
        ("ALLOWED", "list sensitive bucket contents from inside the perimeter"),
        ("BLOCKED", "copy sensitive bucket to external bucket (VPC Service Controls)"),
        ("BLOCKED", "authenticate with a service account key"),
        ("BLOCKED", "create VM in us-central1 (constraints/gcp.resourceLocations)"),
        ("BLOCKED", "create VM with an external IP (constraints/compute.vmExternalIpAccess)"),
        ("ALLOWED", "create VM in us-west1 without an external IP"),
        ("ALLOWED", "create Cloud Router in us-west1"),
        ("BLOCKED", "create Cloud NAT in us-west1 (constraints/compute.restrictCloudNATUsage)"),
    ],
}


def stage(tmp_path: Path) -> Path:
    """The default/secure setups upload their working directory as the
    'sensitive' data; give them a small, known one."""
    work = tmp_path / "work"
    work.mkdir()
    (work / "customer-records.csv").write_text("id,ssn\n1,000-00-0000\n")
    return work


@pytest.mark.parametrize("environment", sorted(ENVIRONMENTS))
def test_environment_scenarios(environment, tmp_path):
    work = stage(tmp_path)
    env = sim_env(work)
    for script in ENVIRONMENTS[environment]:
        proc = run_bash(SCRIPTS / script, work, env)
        assert proc.returncode == 0, f"{script}:\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
    results = read_jsonl(work / "control_results.json")
    assert [(r["observed"], r["description"]) for r in results] == EXPECTED_CONTROLS[environment]
    assert all(r["verdict"] == "PASS" for r in results)
    # The 'default' setup leaked a key; the 'secure' one could not.
    assert (work / "key.json").exists() == (environment == "default")
    assert not (work / "key2.json").exists()


def test_default_exfiltration_lands_in_attacker_bucket(tmp_path):
    work = stage(tmp_path)
    env = sim_env(work)
    for script in ("1a_default.sh", "3a_default.sh", "3a.attack.sh"):
        assert run_bash(SCRIPTS / script, work, env).returncode == 0
    state = json.loads((work / "state" / "state.json").read_text())
    stolen = [k for k in state["objects"] if k.startswith("gs://exfiltrater-gcs/")]
    assert any(k.endswith("customer-records.csv") for k in stolen), stolen


def test_secure_attack_fails_when_a_control_is_missing(tmp_path):
    """Run the secure attack against an unhardened project: every control
    gap is reported and the script exits non-zero."""
    work = stage(tmp_path)
    env = sim_env(work)
    proc = run_bash(SCRIPTS / "4b.attack.sh", work, env)
    assert proc.returncode == 1
    out = plain(proc.stdout + proc.stderr)
    assert "[CONTROL GAP] expected BLOCKED but was ALLOWED: create VM in us-central1" in out
    assert "[CONTROL GAP] expected BLOCKED but was ALLOWED: create Cloud NAT in us-west1" in out


def test_attack_requires_setup_key(tmp_path):
    work = stage(tmp_path)
    for script in ("1a.attack.sh", "3a.attack.sh"):
        proc = run_bash(SCRIPTS / script, work)
        assert proc.returncode == 1 and "run 1a_default.sh first" in proc.stderr


@pytest.mark.parametrize("library,call,method", [
    ("discovery.sh", "discover_iam 123456789012 sa@p.iam.gserviceaccount.com",
     "google.cloud.asset.v1.AssetService.SearchAllIamPolicies"),
    ("persistence.sh", "deploy_vm mitre-default us-central1-a", "v1.compute.instances.insert"),
    ("privilege-escalation.sh", "org_policy_list", "google.cloud.orgpolicy.v2.OrgPolicy.ListPolicies"),
    ("privilege-escalation.sh", "org_iam_policy_modify mitre-secure", "SetOrgPolicy"),
])
def test_demo_function_libraries(library, call, method, tmp_path):
    """discovery.sh, persistence.sh and privilege-escalation.sh are sourced
    during live demos; their functions must work from any directory."""
    work = stage(tmp_path)
    driver = work / "driver.sh"
    driver.write_text(f'#!/usr/bin/env bash\nsource "{SCRIPTS / library}"\n{call}\n')
    proc = run_bash(driver, work)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert method in [e["method"] for e in read_jsonl(work / "audit_logs.json")]


def test_orchestrate_end_to_end(repo_copy):
    """The full runner: 8 scenarios, every technique simulation, cleanup,
    then the dashboard renders from the logs it produced."""
    (repo_copy / "summary.json").write_text("{}")
    env = sim_env(repo_copy)
    for var in ("AUDIT_LOG_FILE", "CONTROL_RESULTS_FILE", "SIM_STATE_DIR", "SIMULATE_GCP"):
        env.pop(var)
    env["FORCE_SIMULATE"] = "true"
    proc = subprocess.run([BASH, "./orchestrate.sh"], cwd=repo_copy, env=env, capture_output=True,
                          text=True, timeout=1200)
    out = plain(proc.stdout)
    assert proc.returncode == 0, out[-4000:] + proc.stderr[-2000:]
    assert out.count("every control behaved as expected") == 8
    assert f"Scripts Executed OK   : {N_TECHNIQUES}" in out
    assert "All tests and demonstrations completed!" in out
    assert "Cleanup complete!" in out
    # cleanup.sh removed the leaked key and generated policy files, and
    # kept everything else in the repository root.
    assert not (repo_copy / "key.json").exists()
    assert not list(repo_copy.glob("iam.*.json")) and not list(repo_copy.glob("compute.*.json"))
    assert (repo_copy / "summary.json").exists()

    controls = read_jsonl(repo_copy / "logs" / "control_results.json")
    assert len(controls) == 25 and all(c["verdict"] == "PASS" for c in controls)
    for log in ("coverage_tests.log", "audit_logs.json", "scenario_1a__Default_Vulnerable_.log"):
        assert (repo_copy / "logs" / log).stat().st_size > 0

    proc = subprocess.run(["python3", "visualize.py"], cwd=repo_copy, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    summary = json.loads((repo_copy / "summary.json").read_text())
    assert summary["status"] == "Success"
    assert summary["metrics"]["total"] == N_TECHNIQUES and summary["metrics"]["errors"] == 0
    assert summary["controls"] == {"total": 25, "passed": 25, "failed": 0, "blocked_attacks": 10}
    assert summary["attack_coverage"]["detected"] == N_TECHNIQUES


def test_orchestrate_reports_failing_scenario(repo_copy):
    """A scenario whose attack is not stopped makes the whole run fail."""
    # Sabotage the hardening: 4b._secure.sh no longer applies its policies.
    secure = repo_copy / "scripts" / "4b._secure.sh"
    secure.write_text(re.sub(r"run_gcloud org-policies set-policy", "true", secure.read_text()))
    # Skip the slow mapping phase so this test stays focused on scenarios.
    (repo_copy / "scripts" / "mappings" / "run_coverage_tests.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    env = sim_env(repo_copy)
    for var in ("AUDIT_LOG_FILE", "CONTROL_RESULTS_FILE", "SIM_STATE_DIR"):
        env.pop(var)
    proc = subprocess.run([BASH, "./orchestrate.sh"], cwd=repo_copy, env=env, capture_output=True,
                          text=True, timeout=600)
    out = plain(proc.stdout)
    assert proc.returncode == 1
    assert "Failed scenarios: 4b (Hardened/Secure)" in out
    assert out.count("every control behaved as expected") == 7


def test_cleanup_only_removes_demo_artifacts(repo_copy):
    keep = ["summary.json", "config.env.template", "notes.json"]
    junk = ["key.json", "key2.json", "iam.disableServiceAccountKeyCreation.json",
            "compute.requireOsLogin.json", "gcp.resourceLocations.json", "persistence-ssh-metadata-config"]
    (repo_copy / "notes.json").write_text("{}")
    for name in junk:
        (repo_copy / name).write_text("x")
    (repo_copy / ".ssh_keys").mkdir()
    env = sim_env(repo_copy)
    proc = subprocess.run([BASH, "./cleanup.sh"], cwd=repo_copy, env=env, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    assert "Cleanup complete!" in plain(proc.stdout)
    for name in keep:
        assert (repo_copy / name).exists(), name
    for name in junk:
        assert not (repo_copy / name).exists(), name
    assert not (repo_copy / ".ssh_keys").exists()
