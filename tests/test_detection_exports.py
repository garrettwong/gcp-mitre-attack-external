"""Detections exported for alerting and other SIEMs: Cloud Monitoring alert
policies, Sigma, YARA-L 2.0 and Splunk, plus the alert-policy deploy
script. All of them are generated from the coverage manifest."""

from __future__ import annotations

import copy
import json
import re
import uuid

import pytest
import yaml

import gcp_simulator
import logging_filter as lf
import mitre_coverage as mc
from conftest import ROOT, SCRIPTS, bash_snippet, read_jsonl, run_bash, sim_env

MANIFEST = mc.load_manifest()
RULES = mc.detection_rules(MANIFEST)
BY_NAME = {r["name"]: r for r in RULES}
EXPORTS = mc.render_detection_exports(RULES)
DEPLOY = SCRIPTS / "deploy_alert_policies.sh"


def test_committed_exports_are_up_to_date():
    """static/mitre/detections/ is generated; run `make artifacts` after
    editing the manifest."""
    committed = {p.relative_to(mc.DETECTIONS_DIR).as_posix(): p.read_text()
                 for p in mc.DETECTIONS_DIR.rglob("*") if p.is_file()}
    assert sorted(committed) == sorted(EXPORTS)
    stale = [rel for rel, text in EXPORTS.items() if committed[rel] != text]
    assert not stale, f"regenerate with `make artifacts`: {stale[:5]}"


def test_export_inventory():
    assert len(EXPORTS) == 3 * len(RULES) + 1
    for r in RULES:
        for rel in (f"cloud-monitoring/{r['name']}.json", f"sigma/{r['name']}.yml", f"yara-l/{r['name']}.yaral"):
            assert rel in EXPORTS


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tactics,expected", [
    (["discovery"], "WARNING"),
    (["collection", "discovery"], "WARNING"),
    (["discovery", "credential-access"], "ERROR"),
    (["persistence", "impact"], "CRITICAL"),
])
def test_severity_takes_the_most_severe_tactic(tactics, expected):
    assert mc.severity({"tactics": tactics}) == expected


def test_every_tactic_has_a_severity():
    assert set(mc.TACTIC_SEVERITY) == set(mc.TACTIC_ORDER)


def test_rule_fields():
    rule = BY_NAME["mitre_t1098_004"]
    assert rule["title"] == "T1098.004 SSH Authorized Keys"
    assert rule["tactics"] == ["persistence", "privilege-escalation"]
    assert rule["severity"] == "ERROR"
    assert BY_NAME["mitre_t1485"]["severity"] == "CRITICAL"
    assert mc.attack_url("T1098.004") == "https://attack.mitre.org/techniques/T1098/004/"


def test_every_rule_filter_parses_and_translates():
    for r in RULES:
        ast = lf.parse(r["filter"])
        assert set(lf.fields(ast)) <= {"logName", "protoPayload.methodName"}
        lf.to_sigma(ast)
        lf.to_yaral(ast)
        lf.to_splunk(ast)


def test_validate_rejects_untranslatable_filters():
    m = copy.deepcopy(MANIFEST)
    m["techniques"]["T1530"]["telemetry"].append({"log": "admin_activity", "method": 'bad\\method'})
    errors = mc.validate(m, mc.load_attack_techniques())
    assert any("T1530: detection filter: backslashes" in e for e in errors), errors


# ---------------------------------------------------------------------------
# Cloud Monitoring
# ---------------------------------------------------------------------------

def test_alert_policies():
    for r in RULES:
        policy = json.loads(EXPORTS[f"cloud-monitoring/{r['name']}.json"])
        assert policy["displayName"] == f"MITRE ATT&CK {r['title']}"
        assert policy["severity"] == r["severity"] in ("CRITICAL", "ERROR", "WARNING")
        assert policy["combiner"] == "OR"
        assert policy["enabled"] is True
        # Log-based alert policies must set a notification rate limit.
        assert policy["alertStrategy"]["notificationRateLimit"]["period"] == "300s"
        (cond,) = policy["conditions"]
        assert cond["conditionMatchedLog"]["filter"] == r["filter"]
        for extractor in cond["conditionMatchedLog"]["labelExtractors"].values():
            assert re.fullmatch(r"EXTRACT\(protoPayload\.[A-Za-z.]+\)", extractor)
        labels = policy["userLabels"]
        assert labels == {"managed_by": "gcp-mitre-attack", "mitre_technique": r["name"]}
        assert all(re.fullmatch(r"[a-z0-9_-]{1,63}", v) for v in labels.values())
        assert r["filter"] in policy["documentation"]["content"]
        assert policy["documentation"]["mimeType"] == "text/markdown"
        assert "notificationChannels" not in policy


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------

def test_sigma_rules():
    ids = set()
    for r in RULES:
        doc = yaml.safe_load(EXPORTS[f"sigma/{r['name']}.yml"])
        assert set(doc) == {"title", "id", "status", "description", "references", "author", "date",
                            "tags", "logsource", "detection", "falsepositives", "level"}
        assert uuid.UUID(doc["id"]).version == 5
        ids.add(doc["id"])
        assert str(doc["date"]) == mc.SIGMA_DATE
        assert doc["logsource"] == {"product": "gcp", "service": "gcp.audit"}
        assert doc["level"] == mc.SIGMA_LEVEL[r["severity"]]
        assert f"attack.{r['technique'].lower()}" in doc["tags"]
        assert all(f"attack.{t}" in doc["tags"] for t in r["tactics"])
        det = doc["detection"]
        names = set(re.findall(r"selection_\d+", det["condition"]))
        assert names == set(det) - {"condition"}
    assert len(ids) == len(RULES)


def test_sigma_detection_is_equivalent_to_the_filter():
    """Re-evaluate the Sigma selections/condition and compare with the
    Logging filter on matching and non-matching entries."""
    rule = BY_NAME["mitre_t1098_004"]
    det = yaml.safe_load(EXPORTS["sigma/mitre_t1098_004.yml"])["detection"]

    def sel_matches(sel, entry):
        for key, want in sel.items():
            field, _, mod = key.partition("|")
            got = lf._values(entry, field.split("."))
            if mod == "contains":
                ok = any(str(want).lower() in str(g).lower() for g in got)
            else:
                ok = any(str(g) == str(want) for g in got)
            if not ok:
                return False
        return True

    def sigma(entry):
        cond = det["condition"]
        env = {k: sel_matches(v, entry) for k, v in det.items() if k != "condition"}
        return eval(cond, {"__builtins__": {}}, env)  # noqa: S307 - generated, trusted

    hit = gcp_simulator.to_log_entry({"method": "v1.compute.instances.setMetadata", "project": "p",
                                      "status": "SUCCESS"})
    miss_method = gcp_simulator.to_log_entry({"method": "v1.compute.instances.get", "project": "p",
                                              "status": "SUCCESS"})
    miss_log = gcp_simulator.to_log_entry({"method": "v1.compute.instances.setMetadata", "project": "p"},
                                          log_id="cloudaudit.googleapis.com%2Fdata_access")
    for entry in (hit, miss_method, miss_log):
        assert sigma(entry) == lf.matches(rule["filter"], entry)
    assert sigma(hit) and not sigma(miss_method) and not sigma(miss_log)


# ---------------------------------------------------------------------------
# YARA-L and Splunk
# ---------------------------------------------------------------------------

YARAL_RULE = re.compile(
    r"^rule (?P<name>[a-z0-9_]+) \{\n  meta:\n(?P<meta>(?:    [a-z_]+ = \"[^\"\n]*\"\n)+)\n"
    r"  events:\n    (?P<events>.+)\n\n  condition:\n    \$e\n\}\n$")


def test_yaral_rules():
    for r in RULES:
        text = EXPORTS[f"yara-l/{r['name']}.yaral"]
        m = YARAL_RULE.match(text)
        assert m, text
        assert m.group("name") == r["name"]
        meta = dict(re.findall(r'    ([a-z_]+) = "([^"]*)"', m.group("meta")))
        assert meta["mitre_attack_technique"] == r["technique"]
        assert meta["severity"] == mc.YARAL_SEVERITY[r["severity"]]
        assert m.group("events") == lf.to_yaral(lf.parse(r["filter"]))
        assert m.group("events").count("(") == m.group("events").count(")")


def test_splunk_saved_searches():
    text = EXPORTS["splunk/savedsearches.conf"]
    stanzas = re.findall(r"^\[(.+)\]$", text, re.M)
    assert stanzas == [f"MITRE ATT&CK {r['title']}" for r in RULES]
    blocks = text.split("\n[")[1:]
    for r, block in zip(RULES, blocks):
        settings = dict(line.split(" = ", 1) for line in block.splitlines()[1:] if " = " in line)
        assert settings["search"].startswith('sourcetype="google:gcp:pubsub:message" | where ')
        assert lf.to_splunk(lf.parse(r["filter"])) in settings["search"]
        assert f'mitre_technique="{r["technique"]}"' in settings["search"]
        assert settings["alert.severity"] == str(mc.SPLUNK_SEVERITY[r["severity"]])
        assert settings["enableSched"] == "1"


# ---------------------------------------------------------------------------
# Writing exports / CLI
# ---------------------------------------------------------------------------

def test_write_detection_exports_replaces_stale_files(tmp_path):
    (tmp_path / "sigma").mkdir()
    (tmp_path / "sigma" / "mitre_t0000.yml").write_text("stale")
    (tmp_path / "sigma" / "keep-dir").mkdir()
    (tmp_path / "unrelated.txt").write_text("not ours")
    written = mc.write_detection_exports(RULES[:2], tmp_path)
    assert len(written) == 3 * 2 + 1
    assert not (tmp_path / "sigma" / "mitre_t0000.yml").exists()
    assert (tmp_path / "sigma" / "keep-dir").is_dir()
    assert (tmp_path / "unrelated.txt").exists()
    assert (tmp_path / "sigma" / f"{RULES[0]['name']}.yml").read_text() == EXPORTS[f"sigma/{RULES[0]['name']}.yml"]


def test_cli_export_detections(tmp_path, capsys):
    assert mc.main(["export-detections", "-o", str(tmp_path)]) == 0
    assert f"wrote {len(EXPORTS)} detection files" in capsys.readouterr().err
    assert (tmp_path / "splunk" / "savedsearches.conf").read_text() == EXPORTS["splunk/savedsearches.conf"]


# ---------------------------------------------------------------------------
# Detections fire on simulated telemetry
# ---------------------------------------------------------------------------

def test_simulation_log_entries_use_the_manifest_log():
    events = [{"method": "storage.objects.get", "project": "p", "status": "SUCCESS (SIMULATED)"},
              {"method": "v1.compute.instances.insert", "project": "p", "status": "DENIED (SIMULATED): x"},
              {"method": "never.seen", "project": "p", "status": "SUCCESS"}]
    entries = mc.simulation_log_entries(events, MANIFEST)
    assert entries[0]["logName"] == "projects/p/logs/cloudaudit.googleapis.com%2Fdata_access"
    assert entries[1]["logName"] == "projects/p/logs/cloudaudit.googleapis.com%2Factivity"
    assert entries[1]["protoPayload"]["status"]["code"] == 7
    assert entries[2]["logName"].endswith("%2Factivity")


def test_firing_rules():
    entry = gcp_simulator.to_log_entry({"method": "v1.compute.instances.setMetadata", "project": "p",
                                        "status": "SUCCESS"})
    fired = mc.firing_rules(RULES, [entry])
    assert "mitre_t1098_004" in fired
    assert "mitre_t1530" not in fired
    assert mc.firing_rules(RULES, []) == []


def test_verify_telemetry_reports_a_detection_that_does_not_fire(monkeypatch):
    real = mc.detection_rules

    def broken(manifest):
        rules = real(manifest)
        for r in rules:
            if r["technique"] == "T1098.004":
                r["filter"] = 'protoPayload.methodName="never.emitted"'
        return rules

    monkeypatch.setattr(mc, "detection_rules", broken)
    assert mc.verify_telemetry(MANIFEST, ["T1098.004"]) == [
        "T1098.004: detection mitre_t1098_004 did not fire on the simulation's audit logs"]


# ---------------------------------------------------------------------------
# deploy_alert_policies.sh
# ---------------------------------------------------------------------------

def _policies(workdir):
    state = json.loads((workdir / "state" / "state.json").read_text())
    return state["resources"]["monitoring policies"]


def test_deploy_creates_then_updates(tmp_path):
    env = sim_env(tmp_path, PROJECT_ID="mitre-secure",
                  NOTIFICATION_CHANNELS="projects/mitre-secure/notificationChannels/1, projects/mitre-secure/notificationChannels/2")
    proc = run_bash(DEPLOY, tmp_path, env, args=["mitre_t1098_004", "mitre_t1530"])
    assert proc.returncode == 0, proc.stderr
    assert "2 created, 0 updated in mitre-secure" in proc.stdout
    policies = _policies(tmp_path)
    assert len(policies) == 2
    for p in policies.values():
        assert p["notificationChannels"] == ["projects/mitre-secure/notificationChannels/1",
                                             "projects/mitre-secure/notificationChannels/2"]
    proc = run_bash(DEPLOY, tmp_path, env, args=["mitre_t1098_004"])
    assert proc.returncode == 0, proc.stderr
    assert "0 created, 1 updated" in proc.stdout
    assert len(_policies(tmp_path)) == 2
    methods = [e["method"] for e in read_jsonl(tmp_path / "audit_logs.json")]
    assert methods.count("gcloud.monitoring.policies.create") == 2
    assert methods.count("gcloud.monitoring.policies.update") == 1


SAMPLE_RULES = ["mitre_t1098_004", "mitre_t1490", "mitre_t1530"]


def _policy_dir(tmp_path, names=SAMPLE_RULES):
    """A small POLICY_DIR, so the deploy-everything path stays fast. (Every
    committed policy is validated in-process by test_alert_policies.)"""
    d = tmp_path / "policies"
    d.mkdir()
    for name in names:
        (d / f"{name}.json").write_text(EXPORTS[f"cloud-monitoring/{name}.json"])
    return d


def test_deploy_all_without_channels(tmp_path):
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path)))
    proc = run_bash(DEPLOY, tmp_path, env)
    assert proc.returncode == 0, proc.stderr
    assert f"{len(SAMPLE_RULES)} created, 0 updated" in proc.stdout
    policies = _policies(tmp_path)
    assert len(policies) == len(SAMPLE_RULES)
    assert all(p["notificationChannels"] == [] for p in policies.values())
    assert {p["userLabels"]["mitre_technique"] for p in policies.values()} == set(SAMPLE_RULES)


def test_deploy_lists_existing_policies_once(tmp_path):
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path)))
    for _ in range(2):
        assert run_bash(DEPLOY, tmp_path, env).returncode == 0
    methods = [e["method"] for e in read_jsonl(tmp_path / "audit_logs.json")]
    assert methods.count("gcloud.monitoring.policies.list") == 2
    assert methods.count("gcloud.monitoring.policies.create") == len(SAMPLE_RULES)
    assert methods.count("gcloud.monitoring.policies.update") == len(SAMPLE_RULES)


def test_deploy_ignores_policies_it_does_not_manage(tmp_path):
    """Another team's policy reusing the mitre_technique label is left alone."""
    foreign = tmp_path / "foreign.json"
    foreign.write_text(json.dumps({"displayName": "theirs",
                                   "userLabels": {"managed_by": "someone-else", "mitre_technique": "mitre_t1490"}}))
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path, ["mitre_t1490"])))
    assert bash_snippet(f'run_gcloud alpha monitoring policies create --policy-from-file="{foreign}"',
                        tmp_path, env).returncode == 0
    proc = run_bash(DEPLOY, tmp_path, env)
    assert proc.returncode == 0, proc.stderr
    assert "1 created, 0 updated" in proc.stdout
    names = sorted(p["displayName"] for p in _policies(tmp_path).values())
    assert names == ["MITRE ATT&CK T1490 Inhibit System Recovery", "theirs"]


def test_deploy_unknown_rule_fails(tmp_path):
    proc = run_bash(DEPLOY, tmp_path, sim_env(tmp_path), args=["mitre_t0000"])
    assert proc.returncode == 1
    assert "no alert policy" in proc.stderr


def test_deploy_requires_generated_policies(tmp_path):
    proc = run_bash(DEPLOY, tmp_path, sim_env(tmp_path, POLICY_DIR=str(tmp_path / "missing")))
    assert proc.returncode == 1
    assert "run 'make artifacts' first" in proc.stderr


def test_committed_policies_live_where_deploy_reads_them():
    assert (ROOT / "static/mitre/detections/cloud-monitoring").is_dir()
    assert 'static/mitre/detections/cloud-monitoring' in DEPLOY.read_text()


def test_yaml_emitter_round_trips():
    doc = {"a": [{"b": 1, "c": [True, False]}, "x"], "empty_list": [], "empty_map": {},
           "weird key": "v: with colon", "n": 3}
    text = "\n".join(mc._yaml(doc)) + "\n"
    assert yaml.safe_load(text) == doc
