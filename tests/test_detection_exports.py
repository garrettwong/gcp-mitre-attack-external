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
THRESHOLDS = [r for r in RULES if r["kind"] == "log_threshold"]
ALERTS = [r for r in RULES if r["purpose"] == "alert"]


def policy_path(rule):
    """Alert rules ship in cloud-monitoring/, hunting rules in cloud-monitoring-hunting/."""
    return f"{'cloud-monitoring' if rule['purpose'] == 'alert' else 'cloud-monitoring-hunting'}/{rule['name']}.json"


def filter_literals(rule):
    """Every quoted value in a rule's filter except log names (which the
    back ends express as log types / sources rather than verbatim)."""
    return [leaf[3] for leaf in lf.leaves(lf.parse(rule["filter"]))
            if leaf[1] != "logName" and isinstance(leaf[3], str) and leaf[3] != "*"]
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
    assert len(EXPORTS) == 3 * len(RULES) + len(THRESHOLDS) + 1
    assert THRESHOLDS and ALERTS
    assert {r["purpose"] for r in RULES} == {"alert", "hunting"}
    for r in THRESHOLDS:
        assert f"log-metrics/{r['name']}.json" in EXPORTS
    for r in RULES:
        for rel in (policy_path(r), f"sigma/{r['name']}.yml", f"yara-l/{r['name']}.yaral"):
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
        if r["source"] == "telemetry":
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
        policy = json.loads(EXPORTS[policy_path(r)])
        assert policy["displayName"] == f"MITRE ATT&CK {r['title']}"
        assert policy["severity"] == r["severity"] in ("CRITICAL", "ERROR", "WARNING")
        assert policy["combiner"] == "OR"
        assert policy["enabled"] is True
        (cond,) = policy["conditions"]
        if r["kind"] == "log_match":
            # Log-based alert policies must set a notification rate limit.
            assert policy["alertStrategy"]["notificationRateLimit"]["period"] == "300s"
            assert cond["conditionMatchedLog"]["filter"] == r["filter"]
            for extractor in cond["conditionMatchedLog"]["labelExtractors"].values():
                assert re.fullmatch(r"EXTRACT\((protoPayload\.[A-Za-z.]+|textPayload|resource\.labels\.instance_id)\)",
                                    extractor)
        else:
            assert "notificationRateLimit" not in policy["alertStrategy"]
            q = cond["conditionPrometheusQueryLanguage"]
            t = r["threshold"]
            assert f"logging_googleapis_com:user_{r['name']}[" in q["query"]
            assert f"sum by ({mc.GROUP_LABELS[t['group_by']]})" in q["query"]
            assert q["query"].endswith(f">= {t['count']}")
            assert "starting point" in policy["documentation"]["content"]
            assert re.fullmatch(r"sum by \([a-z_]+\) \(increase\(logging_googleapis_com:user_[a-z0-9_]+"
                                r"\[\d+[mh]\]\)\) >= \d+", q["query"])
        labels = policy["userLabels"]
        assert labels == {"managed_by": "gcp-mitre-attack", "mitre_technique": r["name"]}
        assert all(re.fullmatch(r"[a-z0-9_-]{1,63}", v) for v in labels.values())
        assert r["filter"] in policy["documentation"]["content"]
        assert policy["documentation"]["mimeType"] == "text/markdown"
        assert "notificationChannels" not in policy


def test_guest_alerts_extract_instance_and_command():
    policy = mc.render_alert_policy(BY_NAME["mitre_t1040_guest_packet_capture"])
    assert policy["conditions"][0]["conditionMatchedLog"]["labelExtractors"] == {
        "instance_id": "EXTRACT(resource.labels.instance_id)", "command": "EXTRACT(textPayload)"}


def test_threshold_log_metrics():
    for r in THRESHOLDS:
        metric = json.loads(EXPORTS[f"log-metrics/{r['name']}.json"])
        label = mc.GROUP_LABELS[r["threshold"]["group_by"]]
        assert metric["name"] == r["name"]
        assert metric["filter"] == r["filter"]
        assert metric["metricDescriptor"]["metricKind"] == "DELTA"
        assert metric["metricDescriptor"]["valueType"] == "INT64"
        assert [lab["key"] for lab in metric["metricDescriptor"]["labels"]] == [label]
        assert metric["labelExtractors"] == {label: f"EXTRACT({r['threshold']['group_by']})"}
        policy = json.loads(EXPORTS[policy_path(r)])
        assert f"sum by ({label})" in policy["conditions"][0]["conditionPrometheusQueryLanguage"]["query"]


def test_promql_windows():
    rule = dict(BY_NAME["mitre_t1082_compute_inventory_burst"])
    assert "[10m]" in mc.promql_query(rule)
    rule["threshold"] = dict(rule["threshold"], window_seconds=7200)
    assert "[2h]" in mc.promql_query(rule)


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------

def test_sigma_rules():
    ids = set()
    for r in RULES:
        docs = list(yaml.safe_load_all(EXPORTS[f"sigma/{r['name']}.yml"]))
        doc = docs[0]
        assert {"title", "id", "status", "description", "references", "author", "date",
                "tags", "logsource", "detection", "falsepositives", "level"} <= set(doc)
        for d in docs:
            assert uuid.UUID(d["id"]).version == 5
            ids.add(d["id"])
            assert str(d["date"]) == mc.SIGMA_DATE
            assert f"attack.{r['technique'].lower()}" in d["tags"]
            assert all(f"attack.{t}" in d["tags"] for t in r["tactics"])
        assert doc["logsource"] in ({"product": "gcp", "service": "gcp.audit"},
                                    {"product": "linux", "service": "auditd"},
                                    {"product": "gcp", "service": "gcp.loadbalancing"})
        det = doc["detection"]
        names = set(re.findall(r"selection_\d+", det["condition"]))
        assert names == set(det) - {"condition"}
        if r["kind"] == "log_match":
            assert len(docs) == 1
            assert doc["level"] == (mc.SIGMA_LEVEL[r["severity"]] if r["purpose"] == "alert" else "low")
            if r["purpose"] == "hunting":
                assert "Use it for hunting, not alerting" in doc["falsepositives"][0]
        else:
            assert len(docs) == 2
            assert doc["name"] == r["name"] and doc["level"] == "informational"
            corr = docs[1]
            assert corr["level"] == mc.SIGMA_LEVEL[r["severity"]]
            t = r["threshold"]
            assert corr["correlation"] == {"type": "event_count", "rules": [r["name"]],
                                           "group-by": [t["group_by"]], "timespan": f"{t['window_seconds'] // 60}m",
                                           "condition": {"gte": t["count"]}}
    assert len(ids) == len(RULES) + len(THRESHOLDS)


def test_sigma_logsources():
    assert yaml.safe_load(EXPORTS["sigma/mitre_t1040_guest_packet_capture.yml"])["logsource"] == \
        {"product": "linux", "service": "auditd"}
    lb = next(yaml.safe_load_all(EXPORTS["sigma/mitre_t1499_003_lb_error_flood.yml"]))
    assert lb["logsource"] == {"product": "gcp", "service": "gcp.loadbalancing"}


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
YARAL_THRESHOLD_RULE = re.compile(
    r"^rule (?P<name>[a-z0-9_]+) \{\n  meta:\n(?P<meta>(?:    [a-z_]+ = \"[^\"\n]*\"\n)+)\n"
    r"  events:\n    (?P<events>.+)\n    \$group = \$e\.(?P<group>[a-z_.]+)\n\n"
    r"  match:\n    \$group over (?P<window>\d+[mh])\n\n"
    r"  outcome:\n    \$event_count = count_distinct\(\$e\.metadata\.id\)\n\n"
    r"  condition:\n    #e >= (?P<count>\d+)\n\}\n$")


def test_yaral_rules():
    for r in RULES:
        text = EXPORTS[f"yara-l/{r['name']}.yaral"]
        m = (YARAL_RULE if r["kind"] == "log_match" else YARAL_THRESHOLD_RULE).match(text)
        assert m, text
        if r["kind"] == "log_threshold":
            assert m.group("group") == lf.FIELDS[r["threshold"]["group_by"]]["yaral"]
            assert int(m.group("count")) == r["threshold"]["count"]
        assert m.group("name") == r["name"]
        meta = dict(re.findall(r'    ([a-z_]+) = "([^"]*)"', m.group("meta")))
        assert meta["mitre_attack_technique"] == r["technique"]
        assert meta["severity"] == (mc.YARAL_SEVERITY[r["severity"]] if r["purpose"] == "alert" else "Informational")
        assert meta["purpose"] == r["purpose"]
        for value in filter_literals(r):
            assert value in m.group("events") or lf.regex_literal(value) in m.group("events"), (r["name"], value)
        assert m.group("events").count("(") == m.group("events").count(")")


def test_splunk_saved_searches():
    text = EXPORTS["splunk/savedsearches.conf"]
    stanzas = re.findall(r"^\[(.+)\]$", text, re.M)
    assert stanzas == [f"MITRE ATT&CK {r['title']}" for r in RULES]
    blocks = text.split("\n[")[1:]
    for r, block in zip(RULES, blocks):
        settings = dict(line.split(" = ", 1) for line in block.splitlines()[1:] if " = " in line)
        assert settings["search"].startswith('sourcetype="google:gcp:pubsub:message" | where ')
        for value in filter_literals(r):
            assert value in settings["search"] or lf.regex_literal(value) in settings["search"], (r["name"], value)
        assert f'mitre_technique="{r["technique"]}"' in settings["search"]
        assert settings["alert.severity"] == str(mc.SPLUNK_SEVERITY[r["severity"]])
        assert settings["enableSched"] == ("1" if r["purpose"] == "alert" else "0")
        if r["kind"] == "log_threshold":
            t = r["threshold"]
            field = lf.FIELDS[t["group_by"]]["splunk"]
            assert f"| stats count by {field} | where count>={t['count']}" in settings["search"]
            assert settings["dispatch.earliest_time"] == f"-{t['window_seconds'] // 60}m"


def test_splunk_hourly_windows_run_hourly():
    rule = dict(BY_NAME["mitre_t1082_compute_inventory_burst"])
    rule["threshold"] = dict(rule["threshold"], window_seconds=3600)
    text = mc.render_splunk([rule])
    assert "cron_schedule = 0 * * * *" in text and "dispatch.earliest_time = -60m" in text


# ---------------------------------------------------------------------------
# Writing exports / CLI
# ---------------------------------------------------------------------------

def test_write_detection_exports_replaces_stale_files(tmp_path):
    (tmp_path / "sigma").mkdir()
    (tmp_path / "sigma" / "mitre_t0000.yml").write_text("stale")
    (tmp_path / "sigma" / "keep-dir").mkdir()
    (tmp_path / "unrelated.txt").write_text("not ours")
    written = mc.write_detection_exports(RULES[:2], tmp_path)
    assert len(written) == 3 * 2 + sum(r["kind"] == "log_threshold" for r in RULES[:2]) + 1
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
        "T1098.004: detection mitre_t1098_004 did not fire on the simulation's logs"]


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


SAMPLE_RULES = ["mitre_t1490_backup_deletion", "mitre_t1666_resource_hierarchy_move",
                "mitre_t1082_compute_inventory_burst"]
SAMPLE_HUNTING = ["mitre_t1098_004", "mitre_t1530"]


def _policy_dir(tmp_path, names=SAMPLE_RULES, sub="policies"):
    """A small policy directory, so the deploy-everything path stays fast.
    (Every committed policy is validated in-process by test_alert_policies.)"""
    d = tmp_path / sub
    d.mkdir()
    for name in names:
        (d / f"{name}.json").write_text(EXPORTS[policy_path(BY_NAME[name])])
    return d


def test_deploy_all_without_channels(tmp_path):
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path)))
    proc = run_bash(DEPLOY, tmp_path, env)
    assert proc.returncode == 0, proc.stderr
    assert f"{len(SAMPLE_RULES)} created, 0 updated in mitre-secure (1 threshold metric(s))" in proc.stdout
    policies = _policies(tmp_path)
    assert len(policies) == len(SAMPLE_RULES)
    state = json.loads((tmp_path / "state" / "state.json").read_text())
    assert set(state["resources"]["logging metrics"]) == {"mitre_t1082_compute_inventory_burst"}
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
    foreign.write_text(json.dumps({"displayName": "theirs", "userLabels": {
        "managed_by": "someone-else", "mitre_technique": "mitre_t1490_backup_deletion"}}))
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path, ["mitre_t1490_backup_deletion"])))
    assert bash_snippet(f'run_gcloud alpha monitoring policies create --policy-from-file="{foreign}"',
                        tmp_path, env).returncode == 0
    proc = run_bash(DEPLOY, tmp_path, env)
    assert proc.returncode == 0, proc.stderr
    assert "1 created, 0 updated" in proc.stdout
    names = sorted(p["displayName"] for p in _policies(tmp_path).values())
    assert names == ["MITRE ATT&CK T1490 Snapshot, snapshot schedule or backup deleted", "theirs"]


def test_deploy_skips_hunting_rules_unless_asked(tmp_path):
    env = sim_env(tmp_path, POLICY_DIR=str(_policy_dir(tmp_path)),
                  HUNTING_DIR=str(_policy_dir(tmp_path, SAMPLE_HUNTING, "hunting")))
    proc = run_bash(DEPLOY, tmp_path, env)
    assert f"{len(SAMPLE_RULES)} created, 0 updated" in proc.stdout
    proc = run_bash(DEPLOY, tmp_path, dict(env, INCLUDE_HUNTING="true"))
    assert proc.returncode == 0, proc.stderr
    assert f"{len(SAMPLE_HUNTING)} created, {len(SAMPLE_RULES)} updated" in proc.stdout
    assert {p["userLabels"]["mitre_technique"] for p in _policies(tmp_path).values()} == \
        set(SAMPLE_RULES) | set(SAMPLE_HUNTING)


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


def test_deploy_creates_then_updates_threshold_metrics(tmp_path):
    env = sim_env(tmp_path)
    name = "mitre_t1082_compute_inventory_burst"
    proc = run_bash(DEPLOY, tmp_path, env, args=[name])
    assert proc.returncode == 0, proc.stderr
    assert f"Creating log-based metric {name}" in proc.stdout
    proc = run_bash(DEPLOY, tmp_path, env, args=[name])
    assert f"Updating log-based metric {name}" in proc.stdout
    assert "(1 threshold metric(s))" in proc.stdout
    cmds = [e["command"] for e in read_jsonl(tmp_path / "audit_logs.json") if e["method"].startswith("gcloud.logging.metrics")]
    assert any(c.startswith(f"logging metrics create {name}") and "--config-from-file=" in c for c in cmds)
    assert any(c.startswith(f"logging metrics update {name}") for c in cmds)


# ---------------------------------------------------------------------------
# Custom detections: positive and negative cases
# ---------------------------------------------------------------------------

def _audit(method, principal="alice@example.com", log="cloudaudit.googleapis.com%2Factivity"):
    return gcp_simulator.to_log_entry({"method": method, "principal": principal, "project": "p",
                                       "status": "SUCCESS"}, log_id=log)


def _guest(cmd):
    return gcp_simulator.to_log_entry({"tool": "guest", "command": cmd, "project": "p",
                                       "resource": "projects/p/zones/z/instances/vm-1"})


def _lb(status, ip="198.51.100.7"):
    return {"logName": "projects/p/logs/requests", "resource": {"type": "http_load_balancer"},
            "httpRequest": {"status": status, "remoteIp": ip}}


def _signin(outcome="loginFailure", user="alice@example.com", ip="198.51.100.9"):
    """Cloud Identity / Workspace sign-in audit entry, as shared to Cloud Logging."""
    return {"logName": "organizations/1/logs/cloudaudit.googleapis.com%2Fdata_access",
            "protoPayload": {"methodName": f"google.login.LoginService.{outcome}",
                             "authenticationInfo": {"principalEmail": user},
                             "requestMetadata": {"callerIp": ip}}}


CASES = [
    ("mitre_t1110", _signin(), True),
    ("mitre_t1110", _signin("loginSuccess"), False),
    ("mitre_t1110_signin_failure_burst", _signin(), True),
    ("mitre_t1110_signin_failure_burst", _signin("loginSuccess"), False),
    ("mitre_t1110_001", _signin(), True),
    ("mitre_t1110_001_signin_failure_burst", _signin(), True),
    ("mitre_t1110_003", _signin(), True),
    ("mitre_t1110_003_signin_failures_from_one_ip", _signin(user="bob@example.com"), True),
    ("mitre_t1110_003_signin_failures_from_one_ip", _audit("google.iam.admin.v1.CreateServiceAccountKey"), False),
    ("mitre_t1110_004", _signin(), True),
    ("mitre_t1110_004_signin_failures_from_one_ip", _signin(), True),
    ("mitre_t1020_001_packet_mirroring", _audit("v1.compute.packetMirrorings.insert"), True),
    ("mitre_t1020_001_packet_mirroring", _audit("beta.compute.packetMirrorings.patch"), True),
    ("mitre_t1020_001_packet_mirroring", _audit("v1.compute.packetMirrorings.delete"), False),
    ("mitre_t1040_guest_packet_capture", _guest("sudo tcpdump -i any -c 10"), True),
    ("mitre_t1040_guest_packet_capture", _guest("whoami"), False),
    ("mitre_t1040_guest_packet_capture", _audit("v1.compute.instances.get"), False),
    ("mitre_t1049_guest_connection_enumeration", _guest("ss -tulpn"), True),
    ("mitre_t1049_guest_connection_enumeration", _guest("sudo lsof -i"), True),
    ("mitre_t1049_guest_connection_enumeration", _guest("ls -la"), False),
    ("mitre_t1074_user_created_bucket", _audit("storage.buckets.create"), True),
    ("mitre_t1074_user_created_bucket",
     _audit("storage.buckets.create", "deployer@p.iam.gserviceaccount.com"), False),
    ("mitre_t1490_backup_deletion", _audit("v1.compute.snapshots.delete"), True),
    ("mitre_t1490_backup_deletion",
     _audit("v1.compute.snapshots.delete", "service-1@compute-system.iam.gserviceaccount.com"), False),  # sensitive-scan: allow (Google service agent domain)
    ("mitre_t1490_backup_deletion", _audit("v1.compute.snapshots.insert"), False),
    ("mitre_t1499_003_lb_error_flood", _lb(429), True),
    ("mitre_t1499_003_lb_error_flood", _lb(503), True),
    ("mitre_t1499_003_lb_error_flood", _lb(200), False),
    ("mitre_t1499_003_lb_error_flood", _lb(404), False),
    ("mitre_t1531_user_removed_service_account", _audit("google.iam.admin.v1.DisableServiceAccount"), True),
    ("mitre_t1531_user_removed_service_account",
     _audit("google.iam.admin.v1.DeleteServiceAccount", "tf@p.iam.gserviceaccount.com"), False),
    ("mitre_t1555_user_read_secret",
     _audit("google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"), True),
    ("mitre_t1555_user_read_secret",
     _audit("google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "app@p.iam.gserviceaccount.com"),
     False),
    ("mitre_t1578_003_mass_instance_deletion",
     _audit("v1.compute.instances.delete", "123@cloudservices.gserviceaccount.com"), False),
    ("mitre_t1666_resource_hierarchy_move", _audit("MoveFolder"), True),
    ("mitre_t1666_resource_hierarchy_move", _audit("google.cloud.resourcemanager.v3.Projects.MoveProject"), True),
    ("mitre_t1666_resource_hierarchy_move", _audit("CreateFolder"), False),
    ("mitre_t1666_resource_hierarchy_move", _audit("RemoveFolder"), False),
]


@pytest.mark.parametrize("name,entry,fires", CASES)
def test_custom_detection_cases(name, entry, fires):
    assert lf.matches(BY_NAME[name]["filter"], entry) is fires


def test_rules_the_simulator_cannot_exercise_have_sample_cases():
    """Rules over logs no CLI call produces (sign-in, load balancer requests)
    are not checked against simulations, so each needs a positive sample."""
    unsimulated = {r["name"] for r in RULES if not mc.is_simulated(r)}
    assert unsimulated == {
        "mitre_t1110", "mitre_t1110_signin_failure_burst", "mitre_t1110_001",
        "mitre_t1110_001_signin_failure_burst", "mitre_t1110_003", "mitre_t1110_003_signin_failures_from_one_ip",
        "mitre_t1110_004", "mitre_t1110_004_signin_failures_from_one_ip", "mitre_t1499_003_lb_error_flood"}
    positives = {name for name, _, fires in CASES if fires}
    assert unsimulated <= positives, sorted(unsimulated - positives)


def test_signin_spraying_rule_groups_by_caller_ip():
    rule = BY_NAME["mitre_t1110_003_signin_failures_from_one_ip"]
    assert rule["threshold"]["group_by"] == "protoPayload.requestMetadata.callerIp"
    assert mc.render_log_metric(rule)["labelExtractors"] == {
        "caller_ip": "EXTRACT(protoPayload.requestMetadata.callerIp)"}
