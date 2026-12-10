"""Behaviour of the shared shell library scripts/common.sh, in simulation
mode and in real mode (against stub CLIs on PATH, never real GCP)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import ROOT, bash_snippet, plain, read_jsonl, sim_env


def stub_bin(tmp_path: Path, tools=("gcloud", "gsutil", "curl")) -> Path:
    """Stubs that log their argv to calls.log and print a canned answer."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for tool in tools:
        (bindir / tool).write_text(
            "#!/bin/sh\n"
            f'echo "{tool} $*" >> "{tmp_path}/calls.log"\n'
            'case "$*" in\n'
            '  "projects describe"*) echo 987654321 ;;\n'
            '  "config get-value project"*) echo "${STUB_PROJECT:-}" ;;\n'
            '  "fail"*) exit 9 ;;\n'
            "esac\n")
        (bindir / tool).chmod(0o755)
    return bindir


def real_env(tmp_path: Path, **extra: str):
    env = {k: v for k, v in os.environ.items()
           if k not in ("SIMULATE_GCP", "FORCE_SIMULATE", "PROJECT_SECURE", "PROJECT_DEFAULT", "MITRE_TECHNIQUE")}
    env["PATH"] = f"{stub_bin(tmp_path)}:{env['PATH']}"
    env["AUDIT_LOG_FILE"] = str(tmp_path / "audit.json")
    env["CONTROL_RESULTS_FILE"] = str(tmp_path / "controls.json")
    env.update(extra)
    return env


# ---------------------------------------------------------------------------
# Simulation mode
# ---------------------------------------------------------------------------

def test_simulation_mode_flags(workdir):
    env = sim_env(workdir)
    env.pop("SIMULATE_GCP")
    env["FORCE_SIMULATE"] = "true"
    proc = bash_snippet('echo "$SIMULATE_GCP $PROJECT_SECURE $PROJECT_DEFAULT [$MITRE_TECHNIQUE]"', workdir, env)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "true mitre-secure mitre-default []"


def test_technique_derived_from_script_name(workdir):
    for name, expected in (("T1078_004_cloud_accounts.sh", "T1078.004"), ("T1530_data.sh", "T1530"),
                           ("helper.sh", "")):
        proc = bash_snippet('echo "[$MITRE_TECHNIQUE]"', workdir, script_name=name)
        assert proc.stdout.strip() == f"[{expected}]", name
    env = sim_env(workdir, MITRE_TECHNIQUE="T1666")
    assert bash_snippet('echo "$MITRE_TECHNIQUE"', workdir, env, "T1530_x.sh").stdout.strip() == "T1666"


def test_run_gcloud_stdout_is_clean_data(workdir):
    """Command substitution captures only data, never the [MOCK] banner."""
    env = sim_env(workdir)
    env.pop("SIM_QUIET")
    proc = bash_snippet('P=$(run_gcloud config get-value project); echo "<$P>"', workdir, env)
    assert proc.stdout.strip() == "<mitre-secure>"
    assert "[MOCK gcloud] config get-value project" in plain(proc.stderr)


def test_audit_log_is_valid_json_and_attributed(workdir):
    snippet = """run_gcloud logging read 'protoPayload.methodName="SetIamPolicy" AND x\\\\y'
run_gsutil mb gs://bucket
run_cmd curl -s https://example.com"""
    proc = bash_snippet(snippet, workdir, script_name="T1530_data.sh")
    assert proc.returncode == 0, proc.stderr
    events = read_jsonl(workdir / "audit_logs.json")
    assert [e["tool"] for e in events] == ["gcloud", "gsutil", "curl"]
    assert all(e["technique"] == "T1530" for e in events)
    assert '"SetIamPolicy"' in events[0]["command"]


def test_simulated_state_is_shared_across_calls(workdir):
    snippet = """run_gcloud compute instances create vm --zone=us-east1-b >/dev/null
run_gcloud compute instances stop vm --zone=us-east1-b
run_gcloud compute instances describe vm --format='get(status)'"""
    assert bash_snippet(snippet, workdir).stdout.strip() == "TERMINATED"


def test_fresh_state_dir_when_unset(workdir):
    env = sim_env(workdir)
    env.pop("SIM_STATE_DIR")
    proc = bash_snippet('echo "$SIM_STATE_DIR"', workdir, env)
    assert Path(proc.stdout.strip()).is_dir()
    assert proc.stdout.strip().startswith(str(workdir))


def test_sim_sleep_is_instant(workdir):
    proc = bash_snippet("SECONDS=0; sim_sleep 30; echo $SECONDS", workdir)
    assert proc.stdout.strip() == "0"


def test_require_cmd_skipped_in_simulation(workdir):
    proc = bash_snippet("require_cmd definitely-not-installed-xyz; echo ok", workdir)
    assert proc.stdout.strip() == "ok"


def test_random_suffix(workdir):
    proc = bash_snippet("random_suffix; random_suffix 12; random_suffix 3", workdir)
    a, b, c = proc.stdout.split()
    assert len(a) == 6 and len(b) == 12 and len(c) == 3
    assert all(ch.isdigit() or ch.islower() for ch in a + b + c)


def test_get_project_number(workdir):
    assert bash_snippet("get_project_number p", workdir).stdout.strip() == "1234567890"
    proc = bash_snippet("get_project_number", workdir)
    assert proc.returncode != 0 and "requires a project ID" in proc.stderr


def test_run_cmd_returns_simulated_response(workdir):
    proc = bash_snippet('run_cmd curl -s -w "%{http_code}" -o /dev/null https://compute.googleapis.com/x', workdir)
    assert proc.stdout.strip() == "200"


# ---------------------------------------------------------------------------
# Control validation helpers
# ---------------------------------------------------------------------------

def test_expect_helpers_record_and_tally(workdir):
    snippet = """expect_blocked "blocked ok" false
expect_allowed "allowed ok" true
finish_controls"""
    proc = bash_snippet(snippet, workdir, script_name="T1098_004_x.sh")
    assert proc.returncode == 0
    assert "[CONTROL OK] blocked as expected: blocked ok" in plain(proc.stdout)
    assert "[EXPOSED] allowed as expected: allowed ok" in plain(proc.stdout)
    assert "Control checks: 2/2" in proc.stdout
    results = read_jsonl(workdir / "control_results.json")
    assert [(r["expected"], r["observed"], r["verdict"]) for r in results] == [
        ("BLOCKED", "BLOCKED", "PASS"), ("ALLOWED", "ALLOWED", "PASS")]
    assert results[0]["technique"] == "T1098.004" and results[0]["simulated"] is True


def test_expect_helpers_report_gaps_without_aborting(workdir):
    snippet = """expect_blocked "a \\"quoted\\" gap" true
expect_allowed "unexpected block" false
echo still-running
finish_controls"""
    proc = bash_snippet(snippet, workdir)
    assert proc.returncode == 1
    assert "still-running" in proc.stdout
    assert "[CONTROL GAP]" in plain(proc.stderr) and "[UNEXPECTED BLOCK]" in plain(proc.stderr)
    assert "Control checks: 0/2" in proc.stdout
    results = read_jsonl(workdir / "control_results.json")
    assert [r["verdict"] for r in results] == ["FAIL", "FAIL"]
    assert results[0]["description"] == 'a "quoted" gap'


def test_expect_blocked_against_simulated_org_policy(workdir):
    policy = workdir / "p.json"
    policy.write_text(json.dumps({"name": "projects/1/policies/iam.disableServiceAccountKeyCreation",
                                  "spec": {"rules": [{"enforce": True}]}}))
    snippet = f"""run_gcloud org-policies set-policy {policy} >/dev/null
expect_blocked "key creation" run_gcloud iam service-accounts keys create k.json --iam-account sa@p
finish_controls"""
    proc = bash_snippet(snippet, workdir)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (workdir / "k.json").exists()


# ---------------------------------------------------------------------------
# query_scc_findings
# ---------------------------------------------------------------------------

def test_query_scc_findings_uses_manifest_categories(workdir):
    proc = bash_snippet("query_scc_findings", workdir, script_name="T1098_004_ssh.sh")
    assert proc.returncode == 0, proc.stderr
    assert 'category="Persistence: GCE Admin Added SSH Key"' in proc.stdout
    events = read_jsonl(workdir / "audit_logs.json")
    assert events[-1]["method"] == "google.cloud.securitycenter.v2.SecurityCenter.ListFindings"
    assert "Persistence: GCE Admin Added SSH Key" in events[-1]["command"]


def test_query_scc_findings_without_detector(workdir):
    proc = bash_snippet("query_scc_findings T1020.001", workdir)
    assert proc.returncode == 0
    assert "No built-in SCC detector maps to T1020.001" in proc.stdout
    assert read_jsonl(workdir / "audit_logs.json") == []


def test_query_scc_findings_requires_org(workdir):
    env = sim_env(workdir, ORG_ID="")
    proc = bash_snippet("query_scc_findings T1078", workdir, env)
    assert proc.returncode == 0 and "ORG_ID not set" in proc.stdout


def test_query_scc_findings_unknown_technique(workdir):
    proc = bash_snippet("query_scc_findings T0000 || echo returned-$?", workdir)
    assert "returned-1" in proc.stdout and "not in the coverage manifest" in proc.stderr


# ---------------------------------------------------------------------------
# Real mode (stub CLIs, never the network)
# ---------------------------------------------------------------------------

def test_real_mode_passes_arguments_through(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    env = real_env(tmp_path, PROJECT_SECURE="p-real")  # sensitive-scan: allow (stub project name)
    snippet = """run_gcloud compute instances list --filter="name:a b"
run_gsutil ls gs://x
run_cmd curl -s https://example.com
get_project_number p-real
sim_sleep 0"""
    proc = bash_snippet(snippet, work, env)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "987654321"
    calls = (tmp_path / "calls.log").read_text().splitlines()
    assert calls == ["gcloud compute instances list --filter=name:a b", "gsutil ls gs://x",
                     "curl -s https://example.com", "gcloud projects describe p-real --format=get(projectNumber)"]
    assert not (tmp_path / "audit.json").exists()


def test_real_mode_failures_propagate(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    env = real_env(tmp_path, PROJECT_SECURE="p")
    proc = bash_snippet("run_gcloud fail; echo unreachable", work, env)
    assert proc.returncode == 9 and "unreachable" not in proc.stdout


def test_real_mode_requires_gcloud(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    env = real_env(tmp_path, PROJECT_SECURE="p")
    # A PATH holding only the utilities common.sh needs: no gcloud anywhere.
    minimal = tmp_path / "minimal-bin"
    minimal.mkdir()
    import shutil
    for tool in ("dirname", "basename", "date", "mkdir", "cat"):
        (minimal / tool).symlink_to(shutil.which(tool))
    env["PATH"] = str(minimal)
    proc = bash_snippet("echo unreachable", work, env)
    assert proc.returncode == 1 and "required command 'gcloud' not found" in proc.stderr


def test_real_mode_require_cmd(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    env = real_env(tmp_path, PROJECT_SECURE="p")
    proc = bash_snippet('require_cmd no-such-tool-xyz "install it"; echo unreachable', work, env)
    assert proc.returncode == 1 and "no-such-tool-xyz" in proc.stderr and "(install it)" in proc.stderr


def _source_from_copy(repo_copy: Path, env, body: str):
    import subprocess
    work = repo_copy / "w"
    work.mkdir(exist_ok=True)
    script = work / "s.sh"
    script.write_text(f'#!/usr/bin/env bash\nsource "{repo_copy}/scripts/common.sh"\n{body}\n')
    return subprocess.run(["bash", str(script)], cwd=work, env=env, capture_output=True, text=True)


def test_real_mode_resolves_project_from_gcloud_config(repo_copy, tmp_path):
    """config.env without PROJECT_SECURE: common.sh asks gcloud."""
    (repo_copy / "config.env").write_text('export PROJECT_DEFAULT="cfg-default"\n')
    env = real_env(tmp_path, STUB_PROJECT="from-gcloud-config")
    proc = _source_from_copy(repo_copy, env, 'echo "$PROJECT_SECURE"')
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "from-gcloud-config"


def test_real_mode_without_any_project_fails_clearly(repo_copy, tmp_path):
    (repo_copy / "config.env").write_text('export PROJECT_DEFAULT="cfg-default"\n')
    env = real_env(tmp_path, STUB_PROJECT="")
    proc = _source_from_copy(repo_copy, env, "echo unreachable")
    assert proc.returncode == 1
    assert "no GCP project configured" in proc.stderr and "unreachable" not in proc.stdout


def test_real_mode_get_project_number_failure(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    env = real_env(tmp_path, PROJECT_SECURE="p")
    (tmp_path / "bin" / "gcloud").write_text("#!/bin/sh\nexit 1\n")
    proc = bash_snippet("get_project_number missing-project", work, env)
    assert proc.returncode == 1 and "cannot resolve project number for 'missing-project'" in proc.stderr


def test_config_env_overrides_defaults(repo_copy):
    (repo_copy / "config.env").write_text('export PROJECT_DEFAULT="cfg-default"\nexport PROJECT_SECURE="cfg-secure"\n')
    proc = _source_from_copy(repo_copy, sim_env(repo_copy), 'echo "$PROJECT_DEFAULT $PROJECT_SECURE"')
    assert proc.stdout.strip() == "cfg-default cfg-secure"
