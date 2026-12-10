#!/usr/bin/env python3
"""A small, strict subset of the Cloud Logging query language.

Every detection in this repository is written once, as a Cloud Logging
filter. This module parses that filter into an AST so it can be

* evaluated against log entries (``matches``), which is how the test suite
  checks that each detection really fires on the telemetry its simulation
  produces; and
* translated for other SIEMs: Sigma (``to_sigma``), Google Security
  Operations YARA-L 2.0 (``to_yaral``) and Splunk SPL (``to_splunk``).

Supported grammar (anything else is rejected, so a detection can never use
a construct that one of the back ends would silently mistranslate)::

    expr    := and ( "OR" and )*
    and     := unary ( "AND" unary )*
    unary   := "NOT" unary | "(" expr ")" | FIELD OP VALUE
    OP      := "=" | ":" | "=~" | ">=" | "<=" | ">" | "<"
    VALUE   := "double-quoted string" | integer | "*"   (``*`` only after ":")

Semantics follow Cloud Logging: ``=`` is equality, ``:`` is a
case-insensitive substring match (``field:*`` tests presence), ``=~`` is an
unanchored regular-expression search, and a comparison against a repeated
field matches if any element matches. Only the fields in ``FIELDS`` may be
used; each one has a mapping for every back end.

Only the Python standard library is used.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

# Field vocabulary and its per-back-end names. ``yaral`` is the Google
# Security Operations UDM field we expect the GCP_CLOUDAUDIT (and AUDITD,
# GCP_LOADBALANCING) parsers to populate; ``splunk`` assumes the Splunk
# Add-on for Google Cloud Platform (Pub/Sub input), which nests the
# LogEntry under ``data``. Sigma rules keep the native LogEntry field names
# (map them with a Sigma processing pipeline).
#
# UNVERIFIED: these mappings were written from the parsers' documentation,
# not checked against parsed events. methodName and principalEmail are the
# most likely to be right; textPayload (auditd), httpRequest.* and callerIp
# are the least. Check them against your own parsed logs before relying on
# the YARA-L or Splunk exports.
FIELDS: Dict[str, Dict[str, str]] = {
    "logName": {"yaral": "metadata.log_type", "splunk": "data.logName"},
    "protoPayload.methodName": {"yaral": "metadata.product_event_type",
                                "splunk": "data.protoPayload.methodName"},
    "protoPayload.serviceName": {"yaral": "target.application",
                                 "splunk": "data.protoPayload.serviceName"},
    "protoPayload.resourceName": {"yaral": "target.resource.name",
                                  "splunk": "data.protoPayload.resourceName"},
    "protoPayload.authenticationInfo.principalEmail": {
        "yaral": "principal.user.email_addresses",
        "splunk": "data.protoPayload.authenticationInfo.principalEmail"},
    "protoPayload.requestMetadata.callerIp": {"yaral": "principal.ip",
                                              "splunk": "data.protoPayload.requestMetadata.callerIp"},
    # Guest telemetry (Ops Agent auditd records): the executed command line.
    "textPayload": {"yaral": "target.process.command_line", "splunk": "data.textPayload"},
    # External Application Load Balancer request logs.
    "httpRequest.status": {"yaral": "network.http.response_code", "splunk": "data.httpRequest.status"},
    "httpRequest.remoteIp": {"yaral": "principal.ip", "splunk": "data.httpRequest.remoteIp"},
}

# logName substrings and the Google Security Operations log type that
# carries them. YARA-L sees log types, not log names, so it cannot tell
# Admin Activity from Data Access entries; both are GCP_CLOUDAUDIT.
YARAL_LOG_TYPES: Dict[str, str] = {
    "cloudaudit.googleapis.com": "GCP_CLOUDAUDIT",
    "/logs/auditd": "AUDITD",
    "/logs/requests": "GCP_LOADBALANCING",
}

OPERATORS = ("=~", ">=", "<=", "=", ":", ">", "<")
NUMERIC_OPS = frozenset({">=", "<=", ">", "<"})

Node = Tuple[Any, ...]


class FilterError(ValueError):
    """The filter is malformed or uses something outside the subset."""


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_TOKEN = re.compile(r"""
    \s*(?:
      (?P<lparen>\() | (?P<rparen>\)) |
      (?P<string>"(?:[^"\\]|\\.)*") |
      (?P<op>=~|>=|<=|=|:|>|<) |
      (?P<number>-?\d+(?![\w.])) |
      (?P<star>\*) |
      (?P<word>[A-Za-z_][A-Za-z0-9_.]*)
    )""", re.VERBOSE)


def _tokens(text: str) -> Iterator[Tuple[str, str]]:
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterError(f"unexpected input at offset {pos}: {text[pos:pos + 20]!r}")
        pos = m.end()
        kind = m.lastgroup
        assert kind is not None
        yield kind, m.group(kind)


def _unquote(raw: str) -> str:
    body = raw[1:-1]
    if "\\" in body.replace('\\"', ""):
        # Backslash escapes mean different things in Cloud Logging, RE2,
        # YARA-L and SPL; keeping them out keeps every translation exact.
        raise FilterError(f"backslashes are not supported in strings: {raw}")
    return body.replace('\\"', '"')


class _Parser:
    def __init__(self, text: str):
        self.toks = list(_tokens(text))
        self.i = 0

    def peek(self) -> Tuple[Optional[str], Optional[str]]:
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self, kind: Optional[str] = None, value: Optional[str] = None) -> str:
        k, v = self.peek()
        if k is None or (kind and k != kind) or (value and v != value):
            raise FilterError(f"expected {value or kind}, got {v!r}")
        self.i += 1
        assert v is not None
        return v

    def parse(self) -> Node:
        node = self.expr()
        if self.i != len(self.toks):
            raise FilterError(f"unexpected {self.peek()[1]!r}")
        return node

    def expr(self) -> Node:
        parts = [self.conj()]
        while self.peek() == ("word", "OR"):
            self.take()
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self) -> Node:
        parts = [self.unary()]
        while self.peek() == ("word", "AND"):
            self.take()
            parts.append(self.unary())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def unary(self) -> Node:
        kind, value = self.peek()
        if (kind, value) == ("word", "NOT"):
            self.take()
            return ("not", self.unary())
        if kind == "lparen":
            self.take()
            node = self.expr()
            self.take("rparen")
            return node
        field = self.take("word")
        if field in ("AND", "OR", "NOT"):
            raise FilterError(f"unexpected {field}")
        if field not in FIELDS:
            raise FilterError(f"unsupported field {field!r} (allowed: {', '.join(sorted(FIELDS))})")
        op = self.take("op")
        vkind, raw = self.peek()
        if vkind is None:
            raise FilterError(f"expected a value after {field} {op}")
        self.take()
        val: Union[str, int]
        if vkind == "string":
            assert raw is not None
            val = _unquote(raw)
            if op in NUMERIC_OPS:
                raise FilterError(f"{field} {op} needs a number")
            if op == "=~":
                if "`" in val or "/" in val:
                    raise FilterError(f"regex for {field} may not contain ` or /")
                re.compile(val)
        elif vkind == "number":
            assert raw is not None
            val = int(raw)
            if op not in NUMERIC_OPS and op != "=":
                raise FilterError(f"{field} {op} needs a string")
        elif vkind == "star":
            if op != ":":
                raise FilterError("'*' is only valid as field:*")
            val = "*"
        else:
            raise FilterError(f"expected a value after {field} {op}, got {raw!r}")
        if op == ":" and val == "":
            raise FilterError(f"{field}: needs a non-empty value")
        return ("cmp", field, op, val)


def parse(text: str) -> Node:
    """Parse a filter into an AST of ``("and"|"or", [nodes])``,
    ``("not", node)`` and ``("cmp", field, op, value)`` tuples."""
    if not text or not text.strip():
        raise FilterError("empty filter")
    return _Parser(text).parse()


def fields(node: Node) -> List[str]:
    """Every field a filter references, in first-use order."""
    out: List[str] = []
    for leaf in leaves(node):
        if leaf[1] not in out:
            out.append(leaf[1])
    return out


def leaves(node: Node) -> Iterator[Node]:
    if node[0] == "cmp":
        yield node
    elif node[0] == "not":
        yield from leaves(node[1])
    else:
        for child in node[1]:
            yield from leaves(child)


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def _values(entry: Any, path: List[str]) -> List[Any]:
    """All values at a dotted path; lists fan out (repeated fields)."""
    if not path:
        if isinstance(entry, list):
            return [x for item in entry for x in _values(item, [])]
        return [] if entry is None else [entry]
    if isinstance(entry, list):
        return [x for item in entry for x in _values(item, path)]
    if isinstance(entry, dict) and path[0] in entry:
        return _values(entry[path[0]], path[1:])
    return []


def _cmp(value: Any, op: str, want: Union[str, int]) -> bool:
    if op == ":":
        return want == "*" or str(want).lower() in str(value).lower()
    if op == "=~":
        return re.search(str(want), str(value)) is not None
    if op == "=":
        if isinstance(want, int) and not isinstance(value, str):
            return value == want
        return str(value) == str(want)
    try:
        num = float(value)
    except (TypeError, ValueError):
        return False
    return {">=": num >= want, "<=": num <= want, ">": num > want, "<": num < want}[op]


def evaluate(node: Node, entry: Dict[str, Any]) -> bool:
    kind = node[0]
    if kind == "and":
        return all(evaluate(c, entry) for c in node[1])
    if kind == "or":
        return any(evaluate(c, entry) for c in node[1])
    if kind == "not":
        return not evaluate(node[1], entry)
    _, field, op, want = node
    return any(_cmp(v, op, want) for v in _values(entry, field.split(".")))


def matches(text: str, entry: Dict[str, Any]) -> bool:
    return evaluate(parse(text), entry)


# ---------------------------------------------------------------------------
# Translation
# ---------------------------------------------------------------------------

def _wrap(parts: List[str], joiner: str, parent_joiner: Optional[str]) -> str:
    text = f" {joiner} ".join(parts)
    return f"({text})" if parent_joiner and parent_joiner != joiner and len(parts) > 1 else text


def to_sigma(node: Node) -> Dict[str, Any]:
    """Sigma ``detection`` block: one named selection per distinct
    comparison and a ``condition`` that mirrors the filter's logic."""
    selections: Dict[str, Dict[str, Any]] = {}
    names: Dict[Tuple[Any, ...], str] = {}

    def leaf(n: Node) -> str:
        _, field, op, val = n
        key = (field, op, val)
        if key not in names:
            names[key] = f"selection_{len(names) + 1}"
            if op == "=":
                sel = {field: val}
            elif op == ":":
                sel = {f"{field}|exists": True} if val == "*" else {f"{field}|contains": val}
            elif op == "=~":
                sel = {f"{field}|re": val}
            else:
                sel = {f"{field}|{ {'>=': 'gte', '<=': 'lte', '>': 'gt', '<': 'lt'}[op] }": val}
            selections[names[key]] = sel
        return names[key]

    def walk(n: Node, parent: Optional[str]) -> str:
        if n[0] == "cmp":
            return leaf(n)
        if n[0] == "not":
            inner = walk(n[1], None)
            return f"not {inner}" if n[1][0] == "cmp" else f"not ({inner})"
        joiner = n[0]
        return _wrap([walk(c, joiner) for c in n[1]], joiner, parent)

    condition = walk(node, None)
    return {**selections, "condition": condition}


_REGEX_SPECIAL = set(".*+?()[{}|$")


def regex_literal(text: str) -> str:
    """A backslash-free regex matching ``text`` literally (special
    characters become one-character classes, ``.`` -> ``[.]``), so it reads
    the same in RE2, PCRE, YARA-L and SPL string literals."""
    if "^" in text or "]" in text:
        raise FilterError(f"cannot express {text!r} as a portable literal regex")
    return "".join(f"[{c}]" if c in _REGEX_SPECIAL else c for c in text)


def _quote(text: str) -> str:
    return '"' + text.replace('"', '\\"') + '"'


def to_yaral(node: Node, var: str = "$e") -> str:
    """YARA-L 2.0 ``events`` expression over UDM fields."""

    def leaf(n: Node) -> str:
        _, field, op, val = n
        udm = f"{var}.{FIELDS[field]['yaral']}"
        if field == "logName":
            if op != ":" or val == "*":
                raise FilterError("YARA-L supports logName only as logName:\"<log id>\"")
            for needle, log_type in YARAL_LOG_TYPES.items():
                if needle in str(val):
                    return f"{udm} = {_quote(log_type)}"
            raise FilterError(f"no Google Security Operations log type for logName:{val!r}")
        if op == "=":
            return f"{udm} = {val}" if isinstance(val, int) else f"{udm} = {_quote(str(val))}"
        if op == ":":
            return f'{udm} != ""' if val == "*" else f"re.regex({udm}, `(?i){regex_literal(str(val))}`)"
        if op == "=~":
            return f"re.regex({udm}, `{val}`)"
        return f"{udm} {op} {val}"

    def walk(n: Node, parent: Optional[str]) -> str:
        if n[0] == "cmp":
            return leaf(n)
        if n[0] == "not":
            return f"not ({walk(n[1], None)})"
        joiner = n[0]
        return _wrap([walk(c, joiner) for c in n[1]], joiner, parent)

    return walk(node, None)


def to_splunk(node: Node) -> str:
    """Splunk ``where`` (eval) expression over the Google Cloud add-on's
    ``data.*`` fields."""

    def leaf(n: Node) -> str:
        _, field, op, val = n
        name = f"'{FIELDS[field]['splunk']}'"
        if op == "=":
            return f"{name}={val}" if isinstance(val, int) else f"{name}={_quote(str(val))}"
        if op == ":":
            if val == "*":
                return f"isnotnull({name})"
            return f"match({name}, {_quote('(?i)' + regex_literal(str(val)))})"
        if op == "=~":
            return f"match({name}, {_quote(str(val))})"
        return f"{name}{op}{val}"

    def walk(n: Node, parent: Optional[str]) -> str:
        if n[0] == "cmp":
            return leaf(n)
        if n[0] == "not":
            return f"NOT ({walk(n[1], None)})"
        joiner = n[0].upper()
        return _wrap([walk(c, joiner) for c in n[1]], joiner, parent)

    return walk(node, None)
