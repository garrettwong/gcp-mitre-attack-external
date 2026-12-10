"""The Terraform secure baseline: the data files the modules read are
generated from the coverage manifest and must stay in sync with it, and the
modules follow the repository's conventions. (`make terraform-test` runs
terraform fmt / validate / test with a mocked provider; CI runs it too.)"""

from __future__ import annotations

import copy
import json
import re

import pytest

import mitre_coverage as mc
from conftest import ROOT

MANIFEST = mc.load_manifest()
TF = ROOT / "terraform"
MODULES = sorted(p for p in (TF / "modules").iterdir() if p.is_dir())
ROOTS = MODULES + sorted(p for p in (TF / "examples").iterdir() if p.is_dir())
BASELINE = mc.render_org_policy_baseline(MANIFEST)
DETECTIONS = mc.render_terraform_detections(mc.detection_rules(MANIFEST))


def test_committed_baseline_is_up_to_date():
    """terraform/baseline/ is generated; run `make artifacts`."""
    for name, text in mc.render_terraform_baseline(MANIFEST).items():
        assert (mc.TERRAFORM_BASELINE_DIR / name).read_text() == text, f"regenerate terraform/baseline/{name}"
    assert sorted(p.name for p in mc.TERRAFORM_BASELINE_DIR.iterdir()) == ["detections.json", "org-policies.json"]


# ---------------------------------------------------------------------------
# Org policy baseline
# ---------------------------------------------------------------------------

def test_every_manifest_constraint_has_a_baseline_setting():
    assert mc.validate_org_policy_baseline(MANIFEST) == []
    assert {p["constraint"] for p in BASELINE} == set(mc.manifest_constraints(MANIFEST)) == set(mc.ORG_POLICY_BASELINE)
    assert set(mc.ORG_POLICY_BASELINE) <= mc.KNOWN_CONSTRAINTS


def test_baseline_records_are_uniform():
    keys = {"constraint", "kind", "enforce", "deny_all", "allowed_values", "denied_values", "input",
            "example", "optional", "techniques"}
    for p in BASELINE:
        assert set(p) == keys
        assert p["kind"] in ("boolean", "list")
        assert (p["kind"] == "boolean") == p["enforce"]
        assert p["techniques"] and all(t in MANIFEST["techniques"] for t in p["techniques"])
        if p["input"]:
            assert p["kind"] == "list" and p["example"] and p["allowed_values"] is None and p["denied_values"] is None


def test_terraform_tests_derive_counts_from_the_baseline():
    """The terraform tests compute expected counts from the generated files
    instead of hard-coding numbers that drift."""
    for test in TF.rglob("*.tftest.hcl"):
        text = test.read_text()
        assert not re.search(r"length\([^)]*\) (==|<) \d{2,}", text), f"{test.relative_to(ROOT)}: hard-coded count"
    org = (TF / "modules/org-policies/tests/org_policies.tftest.hcl").read_text()
    assert 'jsondecode(file("../../baseline/org-policies.json"))' in org
    det = (TF / "modules/detections/tests/detections.tftest.hcl").read_text()
    assert 'r.purpose == "alert"' in det


def test_input_and_optional_constraints():
    assert [p["constraint"] for p in BASELINE if p["optional"]] == ["iam.disableServiceAccountCreation"]
    assert {p["constraint"] for p in BASELINE if p["input"]} == {
        c for c, spec in mc.ORG_POLICY_BASELINE.items() if "input" in spec}


def test_baseline_maps_techniques_to_constraints():
    by_c = {p["constraint"]: p for p in BASELINE}
    assert "T1098.004" in by_c["compute.requireOsLogin"]["techniques"]
    assert by_c["compute.vmExternalIpAccess"]["deny_all"] is True
    assert by_c["iam.allowedPolicyMemberDomains"]["input"] == "allowed_values"
    assert by_c["iam.disableAuditLoggingExemption"]["techniques"] == ["T1685.002"]
    # Constraints that were mapped to techniques they do not stop are gone.
    for removed in ("gcp.restrictServiceUsage", "gcp.detailedAuditLoggingMode", "gcp.restrictNonCmekServices"):
        assert removed not in by_c


@pytest.mark.parametrize("mutate,expected", [
    (lambda b: b.pop("compute.requireOsLogin"), "constraints/compute.requireOsLogin: used by"),
    (lambda b: b.__setitem__("compute.restrictVpcPeering", {"deny_all": True}), "does not use"),
    (lambda b: b["compute.requireOsLogin"].__setitem__("bogus", 1), "unknown baseline keys ['bogus']"),
    (lambda b: b["compute.requireOsLogin"].__setitem__("deny_all", True), "exactly one of"),
    (lambda b: b.__setitem__("compute.requireShieldedVm", {}), "exactly one of"),
    (lambda b: b.__setitem__("gcp.resourceLocations", {"input": "values", "example": ["x"]}), "input must be"),
    (lambda b: b.__setitem__("gcp.resourceLocations", {"input": "allowed_values"}), "input must be"),
    (lambda b: b.__setitem__("run.allowedIngress", {"allowed_values": []}), "non-empty list of strings"),
    (lambda b: b.__setitem__("run.allowedIngress", {"denied_values": [""]}), "non-empty list of strings"),
])
def test_baseline_validation(mutate, expected):
    baseline = copy.deepcopy(mc.ORG_POLICY_BASELINE)
    mutate(baseline)
    errors = mc.validate_org_policy_baseline(MANIFEST, baseline)
    assert any(expected in e for e in errors), errors


def test_validate_reports_baseline_gaps(monkeypatch):
    baseline = copy.deepcopy(mc.ORG_POLICY_BASELINE)
    baseline.pop("storage.uniformBucketLevelAccess")
    monkeypatch.setattr(mc, "ORG_POLICY_BASELINE", baseline)
    errors = mc.validate(MANIFEST, mc.load_attack_techniques())
    assert any("constraints/storage.uniformBucketLevelAccess" in e for e in errors), errors


# ---------------------------------------------------------------------------
# Detections data
# ---------------------------------------------------------------------------

def test_terraform_detections_match_the_cloud_monitoring_exports():
    rules = {r["name"]: r for r in mc.detection_rules(MANIFEST)}
    assert [d["name"] for d in DETECTIONS] == list(rules)
    for d in DETECTIONS:
        policy = mc.render_alert_policy(rules[d["name"]])
        cond = policy["conditions"][0]
        assert d["display_name"] == policy["displayName"]
        assert d["documentation"] == policy["documentation"]["content"]
        assert d["severity"] == policy["severity"]
        assert d["condition_name"] == cond["displayName"]
        if d["kind"] == "log_match":
            assert d["label_extractors"] == cond["conditionMatchedLog"]["labelExtractors"]
            assert d["promql"] is d["metric_label"] is d["metric_label_extractor"] is None
        else:
            metric = mc.render_log_metric(rules[d["name"]])
            assert d["promql"] == cond["conditionPrometheusQueryLanguage"]["query"]
            assert d["label_extractors"] is None
            assert d["metric_label_extractor"] == metric["labelExtractors"][d["metric_label"]]


def test_terraform_detections_carry_purpose():
    assert {d["purpose"] for d in DETECTIONS} == {"alert", "hunting"}
    for d in DETECTIONS:
        telemetry_rule = re.fullmatch(r"mitre_t\d{4}(_\d{3})?", d["name"]) is not None
        assert d["purpose"] == ("hunting" if telemetry_rule else "alert"), d["name"]
    assert 'r.purpose == "alert" || var.include_hunting' in (TF / "modules/detections/main.tf").read_text()


def test_cli_terraform(tmp_path, capsys):
    assert mc.main(["terraform", "-o", str(tmp_path / "out")]) == 0
    assert "wrote Terraform baseline data" in capsys.readouterr().err
    assert json.loads((tmp_path / "out" / "org-policies.json").read_text()) == BASELINE


# ---------------------------------------------------------------------------
# Module conventions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("root", ROOTS, ids=[str(p.relative_to(TF)) for p in ROOTS])
def test_module_layout(root):
    for name in ("main.tf", "variables.tf", "outputs.tf", "versions.tf"):
        assert (root / name).is_file(), f"{root.relative_to(ROOT)}/{name}"
    assert list((root / "tests").glob("*.tftest.hcl")), "every module needs terraform tests"
    for test in (root / "tests").glob("*.tftest.hcl"):
        assert 'mock_provider "google" {}' in test.read_text(), "terraform tests must run offline"
    versions = (root / "versions.tf").read_text()
    assert 'source  = "hashicorp/google"' in versions and 'required_version = ">= 1.7"' in versions


@pytest.mark.parametrize("root", ROOTS, ids=[str(p.relative_to(TF)) for p in ROOTS])
def test_variables_and_outputs_are_documented(root):
    for name, kind in (("variables.tf", "variable"), ("outputs.tf", "output")):
        text = (root / name).read_text()
        blocks = re.split(rf'^{kind} "', text, flags=re.M)[1:]
        assert blocks, f"{root.name}/{name} declares no {kind}s"
        for block in blocks:
            ident = block.split('"', 1)[0]
            assert re.search(r"^\s+description\s+=", block, re.M), f"{root.name}: {kind} {ident} has no description"


def test_modules_read_the_generated_baseline():
    assert "../../baseline/org-policies.json" in (TF / "modules/org-policies/main.tf").read_text()
    assert "../../baseline/detections.json" in (TF / "modules/detections/main.tf").read_text()


def test_example_wires_every_module():
    main = (TF / "examples/secure-org/main.tf").read_text()
    for module in MODULES:
        assert f'source = "../../modules/{module.name}"' in main
    assert (TF / "examples/secure-org/terraform.tfvars.example").is_file()
