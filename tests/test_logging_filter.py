"""The Cloud Logging filter subset that every detection is written in:
parsing, evaluation against LogEntries, and translation to Sigma, YARA-L
and Splunk."""

from __future__ import annotations

import pytest

import logging_filter as lf

ENTRY = {
    "logName": "projects/p/logs/cloudaudit.googleapis.com%2Factivity",
    "protoPayload": {
        "methodName": "v1.compute.instances.setMetadata",
        "resourceName": "projects/p/zones/z/instances/web-1",
        "authenticationInfo": {"principalEmail": "Alice@Example.com"},
        "serviceName": "compute.googleapis.com",
    },
}
REPEATED = {"protoPayload": {"methodName": ["a.b", "c.d"]}}


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_parse_precedence_and_grouping():
    ast = lf.parse('protoPayload.methodName="a" OR protoPayload.methodName="b" AND logName:"x"')
    assert ast == ("or", [("cmp", "protoPayload.methodName", "=", "a"),
                          ("and", [("cmp", "protoPayload.methodName", "=", "b"), ("cmp", "logName", ":", "x")])])
    ast = lf.parse('(protoPayload.methodName="a" OR protoPayload.methodName="b") AND NOT logName:*')
    assert ast[0] == "and" and ast[1][1] == ("not", ("cmp", "logName", ":", "*"))


def test_parse_escaped_quote_and_numbers():
    assert lf.parse(r'protoPayload.resourceName="say \"hi\""') == ("cmp", "protoPayload.resourceName", "=", 'say "hi"')
    assert lf.parse("protoPayload.resourceName>=5") == ("cmp", "protoPayload.resourceName", ">=", 5)
    assert lf.parse("protoPayload.resourceName=-3") == ("cmp", "protoPayload.resourceName", "=", -3)


def test_fields_and_leaves():
    ast = lf.parse('logName:"a" AND (protoPayload.methodName="b" OR NOT logName:"c")')
    assert lf.fields(ast) == ["logName", "protoPayload.methodName"]
    assert len(list(lf.leaves(ast))) == 3


@pytest.mark.parametrize("text,message", [
    ("", "empty filter"),
    ("   ", "empty filter"),
    ('jsonPayload.x:"x"', "unsupported field"),
    ('logName != "x"', "unexpected input"),
    ('logName:"x" AND', "expected word"),
    ('logName:"x" logName:"y"', "unexpected 'logName'"),
    ('(logName:"x"', "expected rparen"),
    ('logName:"x")', "unexpected ')'"),
    ('AND:"x"', "unexpected AND"),
    ('logName:"a\\.b"', "backslashes are not supported"),
    ('logName>="x"', "needs a number"),
    ("logName:5", "needs a string"),
    ("logName=*", "only valid as field:*"),
    ('logName:""', "non-empty value"),
    ("logName:", "expected a value"),
    ("logName: AND", "expected a value"),
    ('protoPayload.methodName=~"a/b"', "may not contain"),
    ('protoPayload.methodName=~"a`b"', "may not contain"),
    ('protoPayload.methodName=~"("', "missing"),
])
def test_parse_rejects(text, message):
    with pytest.raises(Exception) as exc:
        lf.parse(text)
    assert message in str(exc.value)


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ('protoPayload.methodName="v1.compute.instances.setMetadata"', True),
    ('protoPayload.methodName="v1.compute.instances.SETMETADATA"', False),
    ('logName:"CLOUDAUDIT.googleapis.com%2Factivity"', True),
    ('logName:"data_access"', False),
    ("protoPayload.serviceName:*", True),
    ("protoPayload.resourceName:*", True),
    ('protoPayload.methodName=~"instances.(setMetadata|insert)$"', True),
    ('protoPayload.methodName=~"^instances"', False),
    ('NOT protoPayload.authenticationInfo.principalEmail:"gserviceaccount.com"', True),
    ('protoPayload.authenticationInfo.principalEmail:"alice@example"', True),
    ('logName:"activity" AND protoPayload.methodName="x"', False),
    ('logName:"activity" AND (protoPayload.methodName="x" OR protoPayload.serviceName:"compute")', True),
])
def test_evaluate(text, expected):
    assert lf.matches(text, ENTRY) is expected


def test_missing_fields_never_match():
    assert not lf.matches("protoPayload.resourceName:*", {"protoPayload": {}})
    assert not lf.matches('protoPayload.resourceName="x"', {"protoPayload": None})
    assert not lf.matches('protoPayload.resourceName="x"', {})
    assert lf.matches('NOT protoPayload.resourceName="x"', {})


def test_repeated_fields_match_any_element():
    assert lf.matches('protoPayload.methodName="c.d"', REPEATED)
    assert not lf.matches('protoPayload.methodName="e.f"', REPEATED)
    assert lf.matches('protoPayload.methodName="b"', {"protoPayload": [{"methodName": "a"}, {"methodName": "b"}]})


def test_numeric_comparisons():
    entry = {"protoPayload": {"resourceName": 503}}
    assert lf.matches("protoPayload.resourceName>=500", entry)
    assert lf.matches("protoPayload.resourceName>500", entry)
    assert not lf.matches("protoPayload.resourceName<500", entry)
    assert lf.matches("protoPayload.resourceName<=503", entry)
    assert lf.matches("protoPayload.resourceName=503", entry)
    assert lf.matches("protoPayload.resourceName=503", {"protoPayload": {"resourceName": "503"}})
    assert not lf.matches("protoPayload.resourceName>=1", {"protoPayload": {"resourceName": "abc"}})


# ---------------------------------------------------------------------------
# Translation
# ---------------------------------------------------------------------------

COMPLEX = ('(logName:"cloudaudit.googleapis.com%2Factivity" AND protoPayload.methodName=~"a.(b|c)$") '
           'OR (logName:"cloudaudit.googleapis.com%2Fdata_access" AND NOT '
           'protoPayload.authenticationInfo.principalEmail:"gserviceaccount.com" AND protoPayload.resourceName:*)')


def test_regex_literal():
    assert lf.regex_literal("a.b%2F(c)*") == "a[.]b%2F[(]c[)][*]"
    with pytest.raises(lf.FilterError):
        lf.regex_literal("a^b")
    with pytest.raises(lf.FilterError):
        lf.regex_literal("a]b")


def test_to_sigma():
    det = lf.to_sigma(lf.parse(COMPLEX))
    assert det["selection_1"] == {"logName|contains": "cloudaudit.googleapis.com%2Factivity"}
    assert det["selection_2"] == {"protoPayload.methodName|re": "a.(b|c)$"}
    assert det["selection_4"] == {"protoPayload.authenticationInfo.principalEmail|contains": "gserviceaccount.com"}
    assert det["selection_5"] == {"protoPayload.resourceName|exists": True}
    assert det["condition"] == ("(selection_1 and selection_2) or "
                                "(selection_3 and not selection_4 and selection_5)")


def test_to_sigma_dedupes_and_maps_operators():
    det = lf.to_sigma(lf.parse('(logName:"a" AND protoPayload.methodName="x") OR (logName:"a" AND '
                               'NOT (protoPayload.resourceName>=5 OR protoPayload.resourceName<2 OR '
                               'protoPayload.resourceName>9 OR protoPayload.resourceName<=1))'))
    assert det["condition"] == ("(selection_1 and selection_2) or (selection_1 and not "
                                "(selection_3 or selection_4 or selection_5 or selection_6))")
    assert det["selection_3"] == {"protoPayload.resourceName|gte": 5}
    assert det["selection_4"] == {"protoPayload.resourceName|lt": 2}
    assert det["selection_5"] == {"protoPayload.resourceName|gt": 9}
    assert det["selection_6"] == {"protoPayload.resourceName|lte": 1}


def test_to_yaral():
    text = lf.to_yaral(lf.parse(COMPLEX))
    assert text == (
        '($e.metadata.log_type = "GCP_CLOUDAUDIT" and re.regex($e.metadata.product_event_type, `a.(b|c)$`)) or '
        '($e.metadata.log_type = "GCP_CLOUDAUDIT" and not '
        '(re.regex($e.principal.user.email_addresses, `(?i)gserviceaccount[.]com`)) and '
        '$e.target.resource.name != "")')
    assert lf.to_yaral(lf.parse("protoPayload.resourceName>=5 AND protoPayload.resourceName=7")) == \
        "$e.target.resource.name >= 5 and $e.target.resource.name = 7"
    assert lf.to_yaral(lf.parse('protoPayload.serviceName="x"'), var="$x") == '$x.target.application = "x"'


@pytest.mark.parametrize("text", ['logName:"syslog"', 'logName="x"', "logName:*"])
def test_to_yaral_rejects_unmapped_log_names(text):
    with pytest.raises(lf.FilterError):
        lf.to_yaral(lf.parse(text))


def test_to_splunk():
    text = lf.to_splunk(lf.parse(COMPLEX))
    assert text == (
        "(match('data.logName', \"(?i)cloudaudit[.]googleapis[.]com%2Factivity\") AND "
        "match('data.protoPayload.methodName', \"a.(b|c)$\")) OR "
        "(match('data.logName', \"(?i)cloudaudit[.]googleapis[.]com%2Fdata_access\") AND NOT "
        "(match('data.protoPayload.authenticationInfo.principalEmail', \"(?i)gserviceaccount[.]com\")) AND "
        "isnotnull('data.protoPayload.resourceName'))")
    assert lf.to_splunk(lf.parse('protoPayload.resourceName>=5 OR protoPayload.methodName="a\\"b"')) == \
        "'data.protoPayload.resourceName'>=5 OR 'data.protoPayload.methodName'=\"a\\\"b\""
    assert lf.to_splunk(lf.parse("protoPayload.resourceName=5")) == "'data.protoPayload.resourceName'=5"
