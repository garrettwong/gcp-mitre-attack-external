"""The coverage manifest is the contract between the MITRE ATT&CK matrix, the
Google Cloud controls, and the simulation scripts. These tests hold it to
100% coverage of the active ATT&CK IaaS techniques."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

import mitre_coverage as mc
from conftest import MAPPINGS, ROOT

ATTACK = mc.load_attack_techniques()


# ---------------------------------------------------------------------------
# The real manifest
# ---------------------------------------------------------------------------

def test_manifest_validates_cleanly(manifest):
    assert mc.validate(manifest, ATTACK) == []


def test_every_active_iaas_technique_is_mapped_and_detected(manifest):
    assert set(manifest["techniques"]) == set(ATTACK)
    summary = mc.summarize(manifest)
    total = len(ATTACK)
    assert summary["total"] == total
    assert summary["detected"] == total
    assert summary["detected_percent"] == 100.0
    # Prevention is counted honestly: the three groups partition the techniques.
    assert summary["prevention_enforced"] + summary["prevention_practice_only"] + summary["prevention_none"] == total
    assert summary["prevention_enforced"] == sum(
        1 for e in manifest["techniques"].values() if mc.prevention_strength(e) == "enforced")
    assert summary["levels"].get("prevent+detect", 0) == summary["prevention_enforced"]


def test_every_tactic_has_detections(manifest):
    by_tactic = mc.summarize(manifest)["by_tactic"]
    assert set(by_tactic) == set(mc.TACTIC_ORDER)
    for tactic, bucket in by_tactic.items():
        assert bucket["total"] > 0, tactic
        assert bucket["detected"] == bucket["total"], tactic


@pytest.mark.parametrize("tid", ["T1518", "T1578.001", "T1614"])
def test_techniques_without_a_real_preventive_control_list_none(manifest, tid):
    """Discovery-style techniques no control actually stops are left empty
    rather than mapped to a constraint that does not block them."""
    assert manifest["techniques"][tid]["prevention"] == []
    assert mc.prevention_strength(manifest["techniques"][tid]) == "none"


@pytest.mark.parametrize("tid,constraint", [
    ("T1614", "gcp.resourceLocations"),               # limits where resources go, not discovery
    ("T1074", "storage.publicAccessPrevention"),       # staging needs no public access
    ("T1518", "gcp.restrictServiceUsage"),             # restricts enabling services, not listing
    ("T1685.002", "gcp.detailedAuditLoggingMode"),     # Cloud Storage log detail, not tampering
])
def test_stretched_preventions_stay_removed(manifest, tid, constraint):
    used = [p.get("constraint", "") for p in manifest["techniques"][tid]["prevention"]]
    assert f"constraints/{constraint}" not in used


@pytest.mark.parametrize("prevention,strength", [
    ([{"type": "org_policy"}], "enforced"),
    ([{"type": "iam"}, {"type": "vpc_service_controls"}], "enforced"),
    ([{"type": "iam"}, {"type": "configuration"}], "practice"),
    ([], "none"),
])
def test_prevention_strength(prevention, strength):
    assert mc.prevention_strength({"prevention": prevention}) == strength


def test_revoked_and_deprecated_techniques_are_tracked(manifest):
    raw = json.loads((ROOT / "static/mitre/iaas-techniques-array.json").read_text())
    inactive = set()
    for obj in raw:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            inactive.add(next(r["external_id"] for r in obj["external_references"] if r["source_name"] == "mitre-attack"))
    assert inactive == set(manifest["deprecated"])
    for tid, info in manifest["deprecated"].items():
        assert (ROOT / info["script"]).is_file(), tid


def test_scripts_map_one_to_one_onto_techniques(manifest):
    scripts = sorted(p.name for p in MAPPINGS.glob("T*.sh"))
    assert len(scripts) == 104
    assert sorted(Path(e["script"]).name for e in manifest["techniques"].values()) == scripts


def test_script_headers_name_their_technique(manifest):
    for tid, entry in manifest["techniques"].items():
        header = (ROOT / entry["script"]).read_text()[:1500]
        m = re.search(r"Technique:\s*(T\d{4}(?:\.\d{3})?)", header)
        assert m, f"{entry['script']} has no 'Technique:' header"
        assert m.group(1) == tid, entry["script"]


def test_every_org_policy_referenced_anywhere_is_real():
    """A check against a constraint that does not exist can never find a
    policy, so it silently reports 'not found' forever."""
    for path in list((ROOT / "scripts").rglob("*.sh")) + [ROOT / "cleanup.sh"]:
        for constraint in re.findall(r"constraints/([A-Za-z]+\.[A-Za-z0-9]+)", path.read_text()):
            assert constraint in mc.KNOWN_CONSTRAINTS, f"{path.relative_to(ROOT)}: constraints/{constraint}"


def test_scripts_do_not_hard_code_scc_categories():
    """SCC categories come from the manifest via query_scc_findings."""
    for path in MAPPINGS.glob("T*.sh"):
        text = path.read_text()
        assert not re.search(r"category\s*[=:]\s*\\\"", text), f"{path.name} hard-codes an SCC category"


@pytest.mark.parametrize("tid", ["T1098.004", "T1078", "T1213.006"])
def test_scc_filter(manifest, tid):
    flt = mc.scc_filter(manifest["techniques"][tid])
    for d in manifest["techniques"][tid]["detection"]:
        assert f'category="{d["category"]}"' in flt


def test_scc_filter_empty_without_detectors(manifest):
    assert mc.scc_filter(manifest["techniques"]["T1020.001"]) == ""


# ---------------------------------------------------------------------------
# Coverage levels
# ---------------------------------------------------------------------------

ENFORCED = [{"type": "org_policy"}]
GUIDANCE = [{"type": "iam"}]


@pytest.mark.parametrize("entry,level", [
    ({"prevention": ENFORCED, "detection": [1], "telemetry": []}, "prevent+detect"),
    ({"prevention": GUIDANCE, "detection": [1], "telemetry": []}, "detect"),
    ({"prevention": [], "detection": [1], "telemetry": []}, "detect"),
    # Audit telemetry alone is not detection.
    ({"prevention": ENFORCED, "detection": [], "telemetry": [{"method": "m"}]}, "prevent"),
    ({"prevention": GUIDANCE, "detection": [], "telemetry": [{"method": "m"}]}, "visibility"),
    ({"prevention": [], "detection": [], "telemetry": []}, "none"),
])
def test_coverage_level(entry, level):
    assert mc.coverage_level(entry) == level


# ---------------------------------------------------------------------------
# Validation catches broken manifests
# ---------------------------------------------------------------------------

def _broken(manifest, mutate):
    m = copy.deepcopy(manifest)
    mutate(m)
    return mc.validate(m, ATTACK)


def test_validate_allows_techniques_without_prevention(manifest):
    m = copy.deepcopy(manifest)
    m["techniques"]["T1530"]["prevention"] = []
    assert mc.validate(m, ATTACK) == []


@pytest.mark.parametrize("mutate,expected", [
    (lambda m: m["techniques"].pop("T1530"), "T1530: active ATT&CK IaaS technique missing"),
    (lambda m: m["techniques"].__setitem__("T9999", m["techniques"]["T1530"]), "T9999: in manifest but not an active"),
    (lambda m: m["techniques"].__setitem__("T12", m["techniques"]["T1530"]), "T12: malformed technique ID"),
    (lambda m: m["techniques"]["T1530"].__setitem__("name", "Wrong"), "name 'Wrong'"),
    (lambda m: m["techniques"]["T1530"].__setitem__("tactics", ["impact"]), "tactics ['impact']"),
    (lambda m: m["techniques"]["T1530"].__setitem__("script", ""), "no simulation script"),
    (lambda m: m["techniques"]["T1530"].__setitem__("script", "scripts/mappings/T1530_nope.sh"), "does not exist"),
    (lambda m: m["techniques"]["T1530"].__setitem__("script", "scripts/mappings/README.md"), "is not executable"),
    (lambda m: m["techniques"]["T1530"].__setitem__("script", m["techniques"]["T1537"]["script"]), "is named for T1537"),
    (lambda m: m["techniques"]["T1530"]["prevention"].append({"type": "magic"}), "unknown prevention type 'magic'"),
    (lambda m: m["techniques"]["T1530"]["prevention"].append({"type": "org_policy", "constraint": "constraints/compute.madeUp"}),
     "unknown org policy constraint"),
    (lambda m: m["techniques"]["T1530"]["prevention"].append({"type": "org_policy", "constraint": "storage.uniformBucketLevelAccess"}),
     "unknown org policy constraint"),
    (lambda m: m["techniques"]["T1530"]["prevention"].append({"type": "iam"}), "iam prevention needs a description"),
    (lambda m: m["techniques"]["T1530"]["detection"].append({"type": "alert"}), "detection type must be 'scc'"),
    (lambda m: m["techniques"]["T1530"]["detection"].append({"type": "scc", "service": "Magic", "category": "x"}),
     "unknown SCC service 'Magic'"),
    (lambda m: m["techniques"]["T1530"]["detection"].append(
        {"type": "scc", "service": "Event Threat Detection", "category": "COLLECTION: CLOUD STORAGE"}),
     "unknown Event Threat Detection category"),
    (lambda m: m["techniques"]["T1530"].__setitem__("telemetry", []), "no telemetry source"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append({"log": "admin_activity"}), "admin_activity telemetry needs a method"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append({"log": "guest"}), "guest telemetry needs a description"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append({"log": "carrier_pigeon"}), "unknown telemetry log"),
    (lambda m: m["techniques"]["T1530"].__setitem__("telemetry", [{"log": "guest", "description": "x"}]),
     "no Cloud Audit Log method"),
    (lambda m: m["techniques"]["T1530"].update(detection=[]), "T1530: no SCC or custom detection"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append({"log": "admin_activity", "method": "gcloud.storage.cp"}),
     "'gcloud.storage.cp' is a simulator placeholder"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append(
        {"log": "admin_activity", "method": "storage.objects.get", "reproducible": True}),
     "'reproducible' may only be false"),
    (lambda m: m["techniques"]["T1530"]["telemetry"].append(
        {"log": "admin_activity", "method": "storage.objects.get", "reproducible": False}),
     "'reproducible' may only be false, with a note"),
    (lambda m: m["deprecated"].__setitem__("T1530", {"replaced_by": None, "script": m["techniques"]["T1530"]["script"]}),
     "T1530: listed as deprecated and as active"),
    (lambda m: m["deprecated"]["T1081"].__setitem__("replaced_by", "T0000"), "replaced_by T0000"),
    (lambda m: m["deprecated"]["T1081"].__setitem__("script", "scripts/mappings/deprecated/none.sh"), "deprecated script"),
    (lambda m: m["deprecated"].pop("T1108"), "T1108_redundant_access.sh: simulation script not referenced"),
])
def test_validate_rejects(manifest, mutate, expected):
    errors = _broken(manifest, mutate)
    assert any(expected in e for e in errors), errors


# ---------------------------------------------------------------------------
# Generated artifacts
# ---------------------------------------------------------------------------

def test_report(manifest):
    report = mc.render_report(manifest, live={})
    s = mc.summarize(manifest)
    assert f"* With an alerting detection: **{s['detected']} / {s['total']}**" in report
    assert f"**{s['prevention_enforced']} / {s['total']}**" in report
    assert f"* With no known preventive control: **{s['prevention_none']}**" in report
    assert f"* Confirmed against a real Google Cloud project: **0 / {s['total']}**" in report
    assert "| T1614 | System Location Discovery | none known |" in report
    assert "`google.login.LoginService.loginFailure` (not reproducible from the CLI)" in report
    for tac in mc.TACTIC_ORDER:
        assert f"## {tac}" in report
    for tid in manifest["techniques"]:
        assert f"| {tid} |" in report
    assert "## Revoked / deprecated techniques" in report
    assert "(deprecated, no replacement)" in report


def test_committed_report_and_navigator_are_up_to_date(manifest):
    """static/mitre/coverage-matrix.md and gcp-aggregate-layer.json are
    generated; regenerate with `make artifacts` after editing the manifest."""
    report = (ROOT / "static/mitre/coverage-matrix.md").read_text()
    assert report.rstrip("\n") == mc.render_report(manifest).rstrip("\n")
    gcloud_script = (ROOT / "scripts/create_detections.sh").read_text()
    assert gcloud_script == mc.render_detections_gcloud(mc.detection_rules(manifest))
    layer = json.loads((ROOT / "static/mitre/gcp-aggregate-layer.json").read_text())
    assert layer == mc.render_navigator(manifest)
    detections = json.loads((ROOT / "static/mitre/gcp-detections.json").read_text())
    assert detections == mc.detection_rules(manifest)


def test_navigator_layer(manifest):
    layer = mc.render_navigator(manifest)
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["attack"] == "19"
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert ids == set(manifest["techniques"])
    pairs = {(t["techniqueID"], t["tactic"]) for t in layer["techniques"]}
    assert len(pairs) == sum(len(e["tactics"]) for e in manifest["techniques"].values())
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    for tid, e in manifest["techniques"].items():
        assert by_tid[tid]["score"] == mc.LEVEL_SCORES[mc.coverage_level(e)]
    assert by_tid["T1614"]["score"] == mc.LEVEL_SCORES["detect"] < mc.LEVEL_SCORES["prevent+detect"]


def test_detection_rules(manifest):
    rules = mc.detection_rules(manifest)
    telemetry = [r for r in rules if r["source"] == "telemetry"]
    custom = [r for r in rules if r["source"] == "custom"]
    assert len(telemetry) == len(manifest["techniques"])
    assert len(custom) == sum(len(mc.custom_detections(e)) for e in manifest["techniques"].values())
    assert {r["purpose"] for r in telemetry} == {"hunting"} and {r["purpose"] for r in custom} == {"alert"}
    assert len({r["name"] for r in rules}) == len(rules)
    by_tid = {r["technique"]: r for r in telemetry}
    rule = by_tid["T1098.004"]
    assert rule["name"] == "mitre_t1098_004"
    assert 'protoPayload.methodName="v1.compute.instances.setMetadata"' in rule["filter"]
    assert "cloudaudit.googleapis.com%2Factivity" in rule["filter"]
    assert all(r["filter"] for r in rules)
    script = mc.render_detections_gcloud(rules)
    assert script.startswith("#!/usr/bin/env bash")
    assert script.count("gcloud logging metrics create") == len(rules)
    thresholds = [r for r in rules if r["kind"] == "log_threshold"]
    assert script.count("--config-from-file=") == len(thresholds) > 0


def test_detections_shell_is_valid_bash(manifest, tmp_path):
    import subprocess
    path = tmp_path / "d.sh"
    path.write_text(mc.render_detections_gcloud(mc.detection_rules(manifest)))
    assert subprocess.run(["bash", "-n", str(path)], capture_output=True).returncode == 0


def test_script_technique_id():
    assert mc.script_technique_id("T1078_004_cloud_accounts.sh") == "T1078.004"
    assert mc.script_technique_id("scripts/mappings/T1530_data.sh") == "T1530"
    assert mc.script_technique_id("run_coverage_tests.sh") is None
    assert sorted(["T1078.004", "T1078", "T1530"], key=mc.tid_sort_key) == ["T1078", "T1078.004", "T1530"]


def test_load_attack_skips_objects_without_attack_id(tmp_path):
    path = tmp_path / "t.json"
    path.write_text(json.dumps([
        {"name": "x", "external_references": [{"source_name": "capec", "external_id": "C1"}]},
        {"name": "Old", "revoked": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T0001"}]},
        {"name": "Ok", "external_references": [{"source_name": "mitre-attack", "external_id": "T0002"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "impact"},
                               {"kill_chain_name": "other", "phase_name": "x"}]},
    ]))
    assert mc.load_attack_techniques(path) == {"T0002": {"name": "Ok", "tactics": ["impact"]}}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_validate(capsys):
    assert mc.main(["validate"]) == 0
    s = mc.summarize(mc.load_manifest())
    assert (f"{s['total']} techniques, {s['detected']} detected, {s['prevention_enforced']} with "
            f"enforceable prevention, 0 error(s)") in capsys.readouterr().out


def test_cli_validate_failure(tmp_path, manifest, capsys):
    broken = copy.deepcopy(manifest)
    broken["techniques"].pop("T1530")
    path = tmp_path / "m.json"
    path.write_text(json.dumps(broken))
    assert mc.main(["--manifest", str(path), "validate"]) == 1
    assert "T1530" in capsys.readouterr().err


def test_cli_outputs(tmp_path, capsys):
    assert mc.main(["report", "-o", str(tmp_path / "r.md")]) == 0
    assert (tmp_path / "r.md").read_text().startswith("# GCP Coverage")
    assert mc.main(["navigator", "-o", str(tmp_path / "n.json")]) == 0
    assert json.loads((tmp_path / "n.json").read_text())["name"].startswith("GCP")
    assert mc.main(["detections", "--format", "gcloud", "-o", str(tmp_path / "d.sh")]) == 0
    assert mc.main(["detections"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["technique"] == "T1020.001"
    assert mc.main(["summary"]) == 0
    assert json.loads(capsys.readouterr().out)["detected_percent"] == 100.0
    assert mc.main(["telemetry-filter", "T1201"]) == 0
    assert 'protoPayload.methodName="google.cloud.orgpolicy.v2.OrgPolicy.ListPolicies"' in capsys.readouterr().out
    assert mc.main(["telemetry-filter", "T0000"]) == 2
    assert mc.main(["report"]) == 0
    assert "# GCP Coverage" in capsys.readouterr().out


def test_cli_scc_filter(capsys):
    assert mc.main(["scc-filter", "T1098.004"]) == 0
    assert 'category="Persistence: GCE Admin Added SSH Key"' in capsys.readouterr().out
    assert mc.main(["scc-filter", "T0000"]) == 2


def test_cli_verify_telemetry_subset(capsys):
    assert mc.main(["verify-telemetry", "T1098.004", "T1020.001"]) == 0
    assert "verified telemetry for 2/2" in capsys.readouterr().out


def test_verify_telemetry_reports_missing_and_failing(manifest, tmp_path):
    m = copy.deepcopy(manifest)
    m["techniques"]["T1098.004"]["telemetry"].append({"log": "admin_activity", "method": "never.emitted"})
    errors = mc.verify_telemetry(m, ["T1098.004"])
    assert errors == ["T1098.004: simulation did not emit ['never.emitted']"]
    failing = tmp_path / "scripts" / "mappings"
    failing.mkdir(parents=True)
    (failing / "T1098_004_x.sh").write_text("#!/usr/bin/env bash\necho boom >&2\nexit 3\n")
    m["techniques"]["T1098.004"]["script"] = "scripts/mappings/T1098_004_x.sh"
    errors = mc.verify_telemetry(m, ["T1098.004"], root=tmp_path)
    assert errors and "exited 3" in errors[0] and "boom" in errors[0]


# ---------------------------------------------------------------------------
# Custom detections (techniques with no built-in SCC detector)
# ---------------------------------------------------------------------------

def test_every_technique_has_an_scc_or_custom_detection(manifest):
    for tid, e in manifest["techniques"].items():
        assert e["detection"], tid
        if not mc.scc_detections(e):
            assert mc.custom_detections(e), f"{tid} has neither an SCC detector nor a custom detection"
    s = mc.summarize(manifest)
    assert s["scc_detected"] == sum(1 for e in manifest["techniques"].values() if mc.scc_detections(e))
    assert s["custom_detected"] == sum(1 for e in manifest["techniques"].values() if mc.custom_detections(e))
    assert s["scc_detected"] + s["custom_detected"] >= s["total"]


def test_report_lists_custom_detections(manifest):
    report = mc.render_report(manifest)
    assert f"a custom log-based detection for {mc.summarize(manifest)['custom_detected']}" in report
    assert "Packet mirroring policy created or changed (custom, log match)" in report
    assert "Burst of Compute Engine inventory calls (custom, ≥20 per principal in 10 min)" in report
    assert "log-based alert" not in report


def test_navigator_comments_name_custom_detections(manifest):
    layer = mc.render_navigator(manifest)
    comment = next(t["comment"] for t in layer["techniques"] if t["techniqueID"] == "T1020.001")
    assert "Detect: Packet mirroring policy created or changed (custom)" in comment


def _custom(m, tid="T1020.001"):
    return m["techniques"][tid]["detection"][0]


def _threshold(m):
    return _custom(m, "T1082")["threshold"]


@pytest.mark.parametrize("mutate,expected", [
    (lambda m: m["techniques"]["T1020.001"].__setitem__("detection", []), "T1020.001: no SCC or custom detection"),
    (lambda m: _custom(m).__setitem__("id", "Bad-Id"), "custom detection id 'Bad-Id' must match"),
    (lambda m: _custom(m).__setitem__("engine", "magic"), "engine must be one of"),
    (lambda m: _custom(m).__setitem__("title", ""), "needs a title"),
    (lambda m: _custom(m).__setitem__("severity", "LOW"), "severity must be one of"),
    (lambda m: _custom(m).__setitem__("filter", 'jsonPayload.x="y"'), "filter: unsupported field"),
    (lambda m: _custom(m).__setitem__("filter", 'logName:"/logs/syslog"'), "filter: no Google Security Operations log type"),
    (lambda m: _custom(m).__setitem__("threshold", {"count": 5}), "only log_threshold detections take a threshold"),
    (lambda m: _custom(m, "T1082").pop("threshold"), "log_threshold needs a threshold"),
    (lambda m: _threshold(m).__setitem__("count", 1), "threshold count must be an integer >= 2"),
    (lambda m: _threshold(m).__setitem__("count", True), "threshold count must be an integer >= 2"),
    (lambda m: _threshold(m).__setitem__("window_seconds", 90), "whole number of minutes"),
    (lambda m: _threshold(m).__setitem__("window_seconds", 30), "whole number of minutes"),
    (lambda m: _threshold(m).__setitem__("window_seconds", "600"), "whole number of minutes"),
    (lambda m: _threshold(m).__setitem__("group_by", "logName"), "threshold group_by must be one of"),
    (lambda m: m["techniques"]["T1020.001"]["detection"].append(copy.deepcopy(_custom(m))),
     "duplicate custom detection id 'packet_mirroring'"),
])
def test_validate_rejects_bad_custom_detections(manifest, mutate, expected):
    errors = _broken(manifest, mutate)
    assert any(expected in e for e in errors), errors


# ---------------------------------------------------------------------------
# Live validation record
# ---------------------------------------------------------------------------

def test_live_validation_record_is_valid_and_honest(manifest):
    records = mc.load_live_validation()
    assert mc.validate_live_validation(manifest, records) == []
    report = mc.render_report(manifest)
    assert f"**{len(records)} / {len(manifest['techniques'])}**" in report


def test_live_validation_shows_in_the_report(manifest):
    report = mc.render_report(manifest, live={"T1530": {"date": "2027-01-15"}})
    assert "* Confirmed against a real Google Cloud project: **1 /" in report
    assert "| 2027-01-15 |" in report


@pytest.mark.parametrize("records,expected", [
    ({"T9999": {"date": "2027-01-15"}}, "T9999 is not an active technique"),
    ({"T1530": {"date": "Jan 15"}}, "T1530 needs a date"),
    ({"T1530": "yes"}, "T1530 needs a date"),
    ({"T1530": {"date": "2027-01-15", "project": "x"}}, "unknown keys ['project']"),
])
def test_live_validation_rejects(manifest, records, expected):
    errors = mc.validate_live_validation(manifest, records)
    assert any(expected in e for e in errors), errors


def test_live_validation_file_is_optional(tmp_path):
    assert mc.load_live_validation(tmp_path / "missing.json") == {}
    path = tmp_path / "lv.json"
    path.write_text(json.dumps({"techniques": {"T1530": {"date": "2027-01-15"}}}))
    assert mc.load_live_validation(path) == {"T1530": {"date": "2027-01-15"}}
