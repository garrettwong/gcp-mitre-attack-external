"""Shared fixtures and suite-wide guarantees.

Every test must genuinely run: the session fails if any test is skipped,
xfailed or xpassed (see pytest_sessionfinish below), so the suite can never
report green while silently not testing something. (Selecting a subset with
-k / a node ID for local iteration is still allowed.)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
MAPPINGS = SCRIPTS / "mappings"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(ROOT))

ORG_ID = "123456789012"


# ---------------------------------------------------------------------------
# No skipping, ever
# ---------------------------------------------------------------------------

_not_run: List[str] = []


def pytest_runtest_logreport(report):
    if report.skipped:
        kind = "xfail" if hasattr(report, "wasxfail") else "skipped"
        _not_run.append(f"{report.nodeid} ({kind})")
    elif report.when == "call" and hasattr(report, "wasxfail"):
        _not_run.append(f"{report.nodeid} (xpass)")


def pytest_sessionfinish(session, exitstatus):
    if _not_run and os.environ.get("PYTEST_XDIST_WORKER") is None:
        tr = session.config.pluginmanager.get_plugin("terminalreporter")
        if tr is not None:
            tr.write_sep("=", "FAIL: tests that did not run", red=True)
            for nodeid in _not_run:
                tr.write_line(nodeid)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def sim_env(workdir: Path, **extra: str) -> Dict[str, str]:
    """Environment for running a script in simulation mode, fully isolated
    inside ``workdir`` (audit log, simulator state, control results, tmp)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("PROJECT_SECURE", "PROJECT_DEFAULT", "MITRE_TECHNIQUE", "SIM_STATE_DIR",
                        "AUDIT_LOG_FILE", "CONTROL_RESULTS_FILE", "SIM_ACTIVE_PROJECT")}
    (workdir / "state").mkdir(parents=True, exist_ok=True)
    env.update({
        "SIMULATE_GCP": "true",
        "ORG_ID": ORG_ID,
        "AUDIT_LOG_FILE": str(workdir / "audit_logs.json"),
        "CONTROL_RESULTS_FILE": str(workdir / "control_results.json"),
        "SIM_STATE_DIR": str(workdir / "state"),
        "SIM_QUIET": "true",
        "TMPDIR": str(workdir),
    })
    env.update(extra)
    return env


BASH = shutil.which("bash") or "/bin/bash"
ANSI = __import__("re").compile(r"\x1b\[[0-9;]*m")


def plain(text: str) -> str:
    """Strip ANSI colour codes."""
    return ANSI.sub("", text)


def run_bash(script: Path, workdir: Path, env: Optional[Dict[str, str]] = None,
             args: Optional[List[str]] = None, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run([BASH, str(script), *(args or [])], cwd=workdir,
                          env=env if env is not None else sim_env(workdir),
                          capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def bash_snippet(snippet: str, workdir: Path, env: Optional[Dict[str, str]] = None,
                 script_name: str = "snippet.sh") -> subprocess.CompletedProcess:
    """Run ``snippet`` after sourcing common.sh, as if it were a script
    named ``script_name`` (which controls MITRE technique attribution)."""
    path = workdir / script_name
    path.write_text(f'#!/usr/bin/env bash\nsource "{SCRIPTS / "common.sh"}"\n{snippet}\n')
    return run_bash(path, workdir, env)


def read_jsonl(path: Path) -> List[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


@pytest.fixture
def workdir(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def manifest() -> dict:
    import mitre_coverage
    return mitre_coverage.load_manifest()


@pytest.fixture
def repo_copy(tmp_path: Path) -> Path:
    """A throwaway copy of the repository (for scripts that write into the
    repo root, such as orchestrate.sh and cleanup.sh)."""
    dst = tmp_path / "repo"
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", ".terraform", "logs", "__pycache__", ".pytest_cache",
                                                              "htmlcov", ".coverage*", "coverage.xml"))
    return dst
