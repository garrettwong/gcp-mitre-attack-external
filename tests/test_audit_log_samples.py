"""The sample logs in gcp-audit-logs/ must contain no identifying data."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import sanitize_audit_logs as sal

SAMPLES = sal.default_files()

DIRTY = json.dumps({
    "protoPayload": {
        "authenticationInfo": {"principalEmail": "jane.doe@acme-corp.io"},
        "requestMetadata": {"callerIp": "35.238.138.238"},
        "resourceName": "projects/-/serviceAccounts/106627732878159666173",
        "status": {"details": [{"violations": [{
            "subject": "projects/acme-prod-123/serviceAccounts/106627732878159666173?configvalue=106627732878159666173"}]}]},
    },
    "resource": {"labels": {"project_id": "acme-prod-123", "instance_id": "8184164428893347630",
                            "unique_id": "106627732878159666173"}},
    "sourceProperties": {
        "projectId": "acme-prod-123",
        "customerOrganizationNumber": "793924137099",
        "private_key_identifier": "c1d1502136b604d246782b458836284fde3e1ea4",
        "url": "https://github.com/someone/leaky/blob/3c90eb38f3540089380cf5e51885a69a68669174/acme-prod-123-c1d1502136b6.json",
        "vpcServiceControlsUniqueId": "ljv4RZNmza4g69MMoOXBtRrlNKRYTcQdoxQiqlfhmDZhClaMVgjoWA",
        "link": "https://console.cloud.google.com/logs/query;query=insertId%3D%22abc%22?project=acme-prod-123",
        "vm_identifier_0": "acme-prod-123/instance/3631797160546850879",
        "textPayload": "instance-1 bash[1]: wliu: curl metadata",
        "srcIp": "10.128.0.38",
        "doc": "203.0.113.7",
    },
    "resourceContainer": "projects/acme-dev-9",
    "parentName": "//cloudresourcemanager.googleapis.com/folders/561421552790",
    "name": "organizations/793924137099/sources/7454665460954730982/findings/f1",
    "perimeter": "accessPolicies/30507210272/servicePerimeters/p",
    "canonicalName": "projects/1022877695365/sources/7454665460954730982/findings/f1",
    "sourceId": {"projectNumber": "1022877695365"},
}, indent=2)


@pytest.mark.parametrize("path", SAMPLES, ids=[p.name for p in SAMPLES])
def test_sample_is_valid_json_and_clean(path):
    text = path.read_text()
    json.loads(text)
    assert sal.find_leaks(text) == []


@pytest.mark.parametrize("path", SAMPLES, ids=[p.name for p in SAMPLES])
def test_committed_samples_are_already_sanitized(path):
    text = path.read_text()
    assert sal.Sanitizer().rewrite(text) == text


def test_samples_exist():
    assert len(SAMPLES) == 15


def test_find_leaks_detects_every_category():
    found = "\n".join(sal.find_leaks(DIRTY))
    for label in ("organization number", "project number", "folder number", "access policy number",
                  "SCC source number", "service account unique ID", "numeric resource ID", "key identifier",
                  "console deep link", "external repository", "public IP address: 35.238.138.238",
                  "email address: jane.doe@acme-corp.io", "known identifier: wliu"):
        assert label in found, label
    assert "203.0.113.7" not in found and "10.128.0.38" not in found


def test_rewrite_removes_everything():
    clean = sal.Sanitizer().rewrite(DIRTY)
    doc = json.loads(clean)
    assert sal.find_leaks(clean) == ["email address: jane.doe@acme-corp.io"]
    for original in ("acme-prod-123", "acme-dev-9", "793924137099", "1022877695365", "561421552790",
                     "30507210272", "7454665460954730982", "106627732878159666173", "8184164428893347630",
                     "3631797160546850879", "c1d1502136b6", "someone/leaky", "ljv4RZNmza4g", "35.238.138.238", "wliu"):
        assert original not in clean, original
    props = doc["sourceProperties"]
    assert props["projectId"] == "[PROJECT_ID_2]"
    assert doc["resourceContainer"] == "projects/[PROJECT_ID_3]"
    assert props["customerOrganizationNumber"] == "[ORG_ID]"
    assert props["private_key_identifier"] == "[PRIVATE_KEY_ID]"
    assert props["url"] == "https://github.com/example-org/example-repo/blob/[COMMIT_SHA]/[PROJECT_ID_2]-[PRIVATE_KEY_ID_PREFIX].json"
    assert props["vpcServiceControlsUniqueId"] == "[REDACTED_TOKEN]"
    assert props["link"] == "https://console.cloud.google.com/logs/query;query=[REDACTED]"
    assert props["srcIp"] == "10.128.0.38" and props["doc"] == "203.0.113.7"
    assert doc["protoPayload"]["requestMetadata"]["callerIp"] == "192.0.2.1"
    assert doc["name"] == "organizations/[ORG_ID]/sources/[SCC_SOURCE_ID_1]/findings/f1"
    assert doc["perimeter"] == "accessPolicies/[ACCESS_POLICY_ID]/servicePerimeters/p"
    assert doc["sourceId"]["projectNumber"] == "[PROJECT_NUMBER]"
    # The same value maps to the same placeholder everywhere.
    sa = doc["resource"]["labels"]["unique_id"]
    assert doc["protoPayload"]["resourceName"] == f"projects/-/serviceAccounts/{sa}"
    assert sal.Sanitizer().rewrite(clean) == clean  # idempotent


def test_ip_mapping_is_consistent_and_spans_documentation_ranges():
    s = sal.Sanitizer()
    first = s.ip("8.8.8.8")
    assert s.ip("8.8.8.8") == first == "192.0.2.1"
    for i in range(300):
        s.ip(f"1.1.{i // 250}.{i % 250}")
    assert s.ip("1.1.1.49").startswith("198.51.100.")
    assert not sal._is_public("999.1.1.1")


def test_org_and_access_policy_numbering():
    s = sal.Sanitizer()
    assert s.placeholder("ORG_ID", "1") == "[ORG_ID]"
    assert s.placeholder("ORG_ID", "2") == "[ORG_ID_2]"
    assert s.placeholder("FOLDER_ID", "9") == "[FOLDER_ID_1]"


def test_cli_sanitizes_and_checks(tmp_path, capsys):
    dirty = tmp_path / "dirty.log"
    dirty.write_text(DIRTY.replace("jane.doe@acme-corp.io", "user@domain.com"))
    assert sal.main(["--check", str(dirty)]) == 1
    assert "potential leak" in capsys.readouterr().out
    assert sal.main([str(dirty)]) == 0
    assert "sanitized" in capsys.readouterr().out
    assert sal.main(["--check", str(dirty)]) == 0
    assert sal.main([str(dirty)]) == 0
    assert capsys.readouterr().out == "checked 1 file(s): 0 potential leak(s)\n"


def test_cli_defaults_to_repository_samples(capsys):
    assert sal.main(["--check"]) == 0
    assert "checked 15 file(s): 0 potential leak(s)" in capsys.readouterr().out


def test_rewrite_rejects_invalid_json():
    with pytest.raises(ValueError):
        sal.Sanitizer().rewrite("{not json")
