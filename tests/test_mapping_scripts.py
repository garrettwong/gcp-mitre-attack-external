"""Every MITRE ATT&CK technique simulation runs end to end, offline.

Each script executes in simulation mode in its own scratch directory and
must (1) exit 0, (2) leave a valid Cloud-Audit-Log-shaped trail attributed
to its technique, and (3) emit every audit method the coverage manifest
lists as that technique's telemetry, i.e. the simulation really exercises
the API the detection watches."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

import mitre_coverage as mc
from conftest import MAPPINGS, ROOT, SCRIPTS, read_jsonl, run_bash, sim_env

MANIFEST = mc.load_manifest()
TECHNIQUES = sorted(MANIFEST["techniques"].items(), key=lambda kv: mc.tid_sort_key(kv[0]))
RULES: dict = {}
for _rule in mc.detection_rules(MANIFEST):
    RULES.setdefault(_rule["technique"], []).append(_rule)
DEPRECATED = sorted(MANIFEST["deprecated"].items(), key=lambda kv: mc.tid_sort_key(kv[0]))
ALL_SHELL = sorted(set(ROOT.glob("*.sh")) | set(SCRIPTS.rglob("*.sh")))
HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")
QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'[^\']*\'')


def top_level_lines(path: Path):
    """(lineno, line) for code outside heredocs and comments."""
    terminator = None
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if terminator:
            if line.strip() == terminator:
                terminator = None
            continue
        if line.lstrip().startswith("#"):
            continue
        m = HEREDOC.search(line)
        if m and "<<<" not in line:
            terminator = m.group(1)
        yield n, line


@pytest.mark.parametrize("tid,entry", TECHNIQUES, ids=[t for t, _ in TECHNIQUES])
def test_technique_simulation(tid, entry, tmp_path):
    proc = run_bash(ROOT / entry["script"], tmp_path)
    assert proc.returncode == 0, f"{entry['script']} failed:\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
    assert "command not found" not in proc.stderr, proc.stderr
    assert "unbound variable" not in proc.stderr, proc.stderr

    events = read_jsonl(tmp_path / "audit_logs.json")
    own = [e for e in events if e["technique"] == tid]
    assert own, f"{tid} produced no audit events"
    for e in events:
        assert set(e) >= {"timestamp", "tool", "technique", "command", "method", "principal", "status"}
        assert e["status"].startswith(("SUCCESS", "DENIED"))
    emitted = {e["method"] for e in own}
    # Telemetry marked "reproducible": false (Workspace sign-in logs) is real
    # but no CLI call produces it, so the simulation must not claim it.
    missing = [m for m in mc.reproducible_methods(entry) if m not in emitted]
    assert not missing, f"{tid} never called {missing}; emitted {sorted(emitted)}"

    # The technique's exported detection must fire on what the simulation
    # logged (evaluated as a real Cloud Logging filter over LogEntries).
    # Load balancer request logs are not simulated; those rules are tested
    # against sample entries in test_detection_exports.py.
    entries = mc.simulation_log_entries(own, MANIFEST)
    for rule in RULES[tid]:
        if mc.is_simulated(rule):
            assert mc.firing_rules([rule], entries) == [rule["name"]], \
                f"{rule['name']} ({rule['filter']}) matched none of {sorted(emitted)}"


@pytest.mark.parametrize("tid,info", DEPRECATED, ids=[t for t, _ in DEPRECATED])
def test_deprecated_simulation_still_runs(tid, info, tmp_path):
    proc = run_bash(ROOT / info["script"], tmp_path)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert read_jsonl(tmp_path / "audit_logs.json"), f"{tid} produced no audit events"


@pytest.mark.parametrize("script", ALL_SHELL, ids=[str(p.relative_to(ROOT)) for p in ALL_SHELL])
def test_shell_syntax(script):
    proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_shellcheck_reports_no_errors():
    proc = subprocess.run(["shellcheck", "-S", "error", "-x", *map(str, ALL_SHELL)],
                          capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout[-4000:]


SIMULATION_SCRIPTS = sorted(set(MAPPINGS.rglob("T*.sh")) | set(SCRIPTS.glob("[0-9]*.sh"))
                            | {SCRIPTS / n for n in ("discovery.sh", "persistence.sh", "privilege-escalation.sh")})


@pytest.mark.parametrize("script", SIMULATION_SCRIPTS, ids=[p.name for p in SIMULATION_SCRIPTS])
def test_script_conventions(script):
    text = script.read_text()
    lines = text.splitlines()
    assert lines[0] == "#!/usr/bin/env bash", f"{script.name}: shebang"
    depth = len(script.relative_to(SCRIPTS).parts) - 1
    allowed = {'source "$(dirname "$0")/' + "../" * depth + 'common.sh"',
               'source "$(dirname "${BASH_SOURCE[0]}")/' + "../" * depth + 'common.sh"'}
    assert lines[1] in allowed, f"{script.name}: must source common.sh first"
    for n, line in top_level_lines(script):
        stripped = line.strip()
        # Text inside quotes (e.g. gcloud compute ssh --command="...") runs on
        # the remote VM, not locally; only inspect the local command words.
        local = QUOTED.sub('""', stripped)
        # Every cloud call goes through a wrapper so simulation can intercept it.
        assert not re.search(r"(^|[;&|(]|\$\()\s*(gcloud|gsutil|bq|curl|ssh|nmap|nc)\s", local), \
            f"{script.name}:{n}: call cloud tools via run_gcloud / run_gsutil / run_cmd: {stripped}"
        assert not re.search(r"(^|[;&|(])\s*sleep\s", local), f"{script.name}:{n}: use sim_sleep"
        assert "/dev/urandom" not in stripped, f"{script.name}:{n}: use random_suffix (SIGPIPE under pipefail)"
    assert script.stat().st_mode & 0o111, f"{script.name} is not executable"


def test_no_network_tools_run_in_simulation(tmp_path):
    """A poisoned PATH proves simulation never shells out to real cloud or
    network tools: each stub records its invocation and fails."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    marker = tmp_path / "called.txt"
    for tool in ("gcloud", "gsutil", "bq", "curl", "ssh", "nc", "nmap", "kubectl"):
        stub = bindir / tool
        stub.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{marker}"\nexit 97\n')
        stub.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    env = sim_env(work)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    sample = ["T1213_006_databases.sh", "T1528_steal_application_access_token.sh",
              "T1190_exploit_public_facing_application.sh", "T1046_network_service_discovery.sh",
              "T1606_001_web_cookies.sh", "T1621_multi_factor_authentication_request_generation.sh"]
    for name in sample:
        proc = run_bash(MAPPINGS / name, work, env)
        assert proc.returncode == 0, f"{name}: {proc.stderr[-1500:]}"
    assert not marker.exists(), marker.read_text()


def test_coverage_runner(tmp_path):
    """run_coverage_tests.sh executes every technique simulation and reports 100%."""
    env = sim_env(tmp_path)
    proc = subprocess.run(["bash", str(MAPPINGS / "run_coverage_tests.sh")], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=900)
    out = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
    assert proc.returncode == 0, out[-3000:] + proc.stderr[-2000:]
    assert f"Total TTPs Evaluated  : {len(TECHNIQUES)}" in out
    assert f"Scripts Executed OK   : {len(TECHNIQUES)}" in out
    assert "Execution Errors      : 0" in out
    n = len(TECHNIQUES)
    assert f"Techniques detected    : {n}/{n} (SCC finding or custom detection)" in out
    s = mc.summarize(MANIFEST)
    assert f"Enforceable prevention : {s['prevention_enforced']}/{n}" in out
    assert "Target Achieved" not in out


@pytest.mark.parametrize("tid,entry", TECHNIQUES, ids=[t for t, _ in TECHNIQUES])
def test_scripts_query_detection_and_telemetry_from_the_manifest(tid, entry):
    """Every simulation reads its SCC detectors and its audit telemetry
    through the manifest-driven helpers, so neither query can drift from
    the detections (hand-written log queries did, in 21 scripts)."""
    text = (ROOT / entry["script"]).read_text()
    assert re.search(r"^\s*query_scc_findings\b", text, re.M), entry["script"]
    assert re.search(r"^\s*query_technique_telemetry\b", text, re.M), entry["script"]


# Narration that describes an attack the code does not perform.
PRETEND = re.compile(r"in a real (scenario|attack|environment|world)|in reality|would be used|"
                     r"non[-_ ]?existent[-_ ]?key", re.I)


@pytest.mark.parametrize("script", ALL_SHELL, ids=[str(p.relative_to(ROOT)) for p in ALL_SHELL])
def test_scripts_do_not_pretend(script):
    for n, line in enumerate(script.read_text().splitlines(), 1):
        assert not PRETEND.search(line), f"{script.relative_to(ROOT)}:{n}: {line.strip()}"


def test_key_activation_is_never_used_as_attack_telemetry():
    """`gcloud auth activate-service-account` is local to gcloud and leaves
    no audit log, so it cannot stand in for a sign-in attempt."""
    for path in sorted(MAPPINGS.rglob("T*.sh")):
        text = path.read_text()
        assert not re.search(r"activate-service-account[^\n]*(guess|non|fake|invalid|/tmp/)", text), path.name
