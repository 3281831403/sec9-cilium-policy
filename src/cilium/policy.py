"""Cilium style endpoint policy: selectors, ports, verdicts and enforcement.

A policy is a newline separated ``key=value`` document with at most four
fields.  Each rule is an ``effect|selector|ports`` triple (the legacy
``effect:selector|ports`` spelling is accepted as well).  A selector is a
comma separated ``key=value`` list where a ``*`` value matches anything.
Ports are ``PROTO:port`` or ``PROTO:low-high`` with an inclusive range.

``evaluate`` walks parse, direction, digest, identity, endpoint, port, rules,
state and settle in that order, so a failure never publishes a later marker.
"""

from __future__ import annotations

import hashlib
import hmac
import re

VERSION = "1"
MAX_ENTRIES = 8
MAX_LABELS = 6
MAX_PORTS = 6
MAX_FIELDS = 4
MAX_LABEL = 63
DIRECTIONS = ("ingress", "egress")
PROTOS = ("TCP", "UDP", "SCTP")
EFFECTS = ("allow", "deny")
STATES = ("draft", "enforced", "revoked")
EVENTS = ("enforce", "revoke", "expire")
TERMINAL = ("revoked",)
_REQUIRED = ("direction", "rules")
_HEX = set("0123456789abcdef")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_KEY = re.compile(r"^([a-zA-Z][a-zA-Z0-9_]{0,15}|\*)$")
_VALUE = re.compile(r"^[a-z0-9.*-]{1,32}$")
_PORT = re.compile(r"^([A-Z]{3}):(\d{1,5})(?:-(\d{1,5}))?$")
_TRANSITIONS = {
    ("draft", "enforce"): "enforced",
    ("enforced", "revoke"): "revoked",
    ("enforced", "expire"): "revoked",
}
_NEED_STATE = {"enforce": "draft", "revoke": "enforced", "expire": "enforced"}
_ERROR = "invalid cilium policy"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "identity": None,
    "direction": None,
    "digest_ok": False,
    "state": None,
}


def parse_selector(text):
    """Return the selector as sorted pairs; duplicate keys are illegal."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    pairs = []
    for part in text.split(","):
        pair = part.strip()
        key, separator, value = pair.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if not _KEY.match(key) or not _VALUE.match(value):
            raise ValueError(_ERROR)
        pairs.append((key, value))
    if not 1 <= len(pairs) <= MAX_LABELS:
        raise ValueError(_ERROR)
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError(_ERROR)
    return tuple(sorted(pairs))


def _ports(text):
    items = [item.strip() for item in text.split(",")]
    items = [item for item in items if item]
    if not 1 <= len(items) <= MAX_PORTS:
        raise ValueError(_ERROR)
    ports = []
    for item in items:
        match = _PORT.match(item)
        if not match:
            raise ValueError(_ERROR)
        proto = match.group(1)
        low = int(match.group(2))
        high = int(match.group(3)) if match.group(3) else low
        if not 1 <= low <= high <= 65535:
            raise ValueError(_ERROR)
        ports.append((proto, low, high))
    if len(set(ports)) != len(ports):
        raise ValueError(_ERROR)
    return tuple(sorted(ports))


def parse_policy(text):
    """Split the policy and enforce entry, selector and port limits."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split("\n")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    direction = fields["direction"]
    if direction not in DIRECTIONS:
        raise ValueError(_ERROR)
    raw = [item.strip() for item in fields["rules"].split(";") if item.strip()]
    if not 1 <= len(raw) <= MAX_ENTRIES:
        raise ValueError(_ERROR)
    rules = []
    for item in raw:
        segments = [segment.strip() for segment in item.split("|")]
        if len(segments) == 3:
            effect, selector_text, port_text = segments
        elif len(segments) == 2:
            head, port_text = segments
            effect, colon, selector_text = head.partition(":")
            if not colon:
                raise ValueError(_ERROR)
        else:
            raise ValueError(_ERROR)
        if effect not in EFFECTS:
            raise ValueError(_ERROR)
        rule = {
            "effect": effect,
            "selector": parse_selector(selector_text),
            "ports": _ports(port_text),
        }
        if rule in rules:
            raise ValueError(_ERROR)
        rules.append(rule)
    digest = fields.get("digest", "").lower()
    if digest and (len(digest) != 64 or not set(digest) <= _HEX):
        raise ValueError(_ERROR)
    return {
        "direction": direction,
        "rules": tuple(rules),
        "digest": digest,
        "fields": tuple(sorted(seen)),
    }


def normalize_identity(identity):
    """Return namespace/name folded to its canonical lower case spelling."""
    if not isinstance(identity, str):
        raise ValueError(_ERROR)
    value = identity.strip().lower()
    namespace, separator, name = value.partition("/")
    if not separator or not namespace or not name:
        raise ValueError(_ERROR)
    if "/" in name:
        raise ValueError(_ERROR)
    for part in (namespace, name):
        if not 1 <= len(part) <= MAX_LABEL:
            raise ValueError(_ERROR)
        if part[0] == "-" or part[-1] == "-":
            raise ValueError(_ERROR)
        if not set(part) <= _NAME_CHARS:
            raise ValueError(_ERROR)
    return namespace + "/" + name


def endpoint_match(selector, labels):
    """Return True when every selector pair is carried by the endpoint."""
    if not isinstance(labels, dict):
        raise ValueError(_ERROR)
    for key, value in selector:
        if key == "*":
            continue
        if key not in labels:
            return False
        if value != "*" and labels[key] != value:
            return False
    return True


def decide(policy, labels, proto, port):
    """Return deny when any rule denies, else allow on a match, else deny."""
    if not isinstance(proto, str):
        raise ValueError(_ERROR)
    protocol = proto.strip().upper()
    if protocol not in PROTOS:
        raise ValueError(_ERROR)
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(_ERROR)
    if not 1 <= port <= 65535:
        raise ValueError(_ERROR)
    denied = False
    matched = False
    for rule in policy["rules"]:
        if not endpoint_match(rule["selector"], labels):
            continue
        covered = False
        for rule_proto, low, high in rule["ports"]:
            if rule_proto == protocol and low <= port <= high:
                covered = True
                break
        if not covered:
            continue
        matched = True
        if rule["effect"] == "deny":
            denied = True
    if denied or not matched:
        return "deny"
    return "allow"


def _entry_text(rule):
    selector = ",".join(key + "=" + value for key, value in rule["selector"])
    ports = ",".join(
        ("%s:%d" % (proto, low)) if low == high else ("%s:%d-%d" % (proto, low, high))
        for proto, low, high in rule["ports"]
    )
    return rule["effect"] + "|" + selector + "|" + ports


def policy_digest(policy):
    """Return the order independent SHA-256 of the whole policy."""
    parts = ["direction=" + policy["direction"]]
    parts.extend(sorted(_entry_text(rule) for rule in policy["rules"]))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(policy, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, policy_digest(policy))


def apply_state(state, event):
    """Return the successor state; revoked is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def _labels(labels):
    if not isinstance(labels, dict) or not labels:
        raise ValueError(_ERROR)
    out = {}
    for key, value in labels.items():
        if not isinstance(key, str) or not _KEY.match(key) or key == "*":
            raise ValueError(_ERROR)
        if not isinstance(value, str) or not _VALUE.match(value):
            raise ValueError(_ERROR)
        out[key] = value
    return out


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic policy verdict."""
    result = dict(_EMPTY)
    try:
        policy = parse_policy(text)
        state = ctx["state"]
        event = ctx["event"]
        direction = ctx["direction"]
        identity = ctx["identity"]
        labels = ctx["labels"]
        protocol = ctx["protocol"]
        port = ctx["port"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "direction"
    result["reason"] = "out_of_scope"
    if direction != policy["direction"]:
        return result
    result["direction"] = policy["direction"]
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        pinned = verify_digest(policy, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "identity"
    result["reason"] = "bad_identity"
    try:
        identity = normalize_identity(identity)
    except ValueError:
        return result
    result["identity"] = identity
    result["stage"] = "endpoint"
    result["reason"] = "bad_labels"
    try:
        labels = _labels(labels)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "port"
    result["reason"] = "bad_port"
    try:
        verdict = decide(policy, labels, protocol, port)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "rules"
    result["reason"] = "denied"
    if verdict != "allow":
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = apply_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_ENTRIES",
    "DIRECTIONS",
    "PROTOS",
    "STATES",
    "EVENTS",
    "parse_policy",
    "parse_selector",
    "normalize_identity",
    "endpoint_match",
    "decide",
    "policy_digest",
    "verify_digest",
    "apply_state",
    "evaluate",
]