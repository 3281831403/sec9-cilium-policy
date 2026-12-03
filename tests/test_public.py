"""Public smoke tests for Cilium style endpoint policy."""

from __future__ import annotations

import hashlib

import pytest

from cilium import (
    apply_state,
    decide,
    endpoint_match,
    evaluate,
    normalize_identity,
    parse_policy,
    parse_selector,
    policy_digest,
    verify_digest,
)

RULES = (
    ("allow", (("app", "frontend"), ("tier", "web")), (("TCP", 80, 80), ("TCP", 8080, 8090))),
    ("deny", (("app", "attacker"),), (("TCP", 22, 22),)),
)


def rule_text(rule):
    effect, selector, ports = rule
    pairs = ",".join("%s=%s" % item for item in selector)
    spans = ",".join(
        "%s:%d" % (proto, low) if low == high else "%s:%d-%d" % (proto, low, high)
        for proto, low, high in ports
    )
    return effect + ":" + pairs + "|" + spans


def entry_text(rule):
    effect, selector, ports = rule
    pairs = ",".join("%s=%s" % item for item in sorted(selector))
    spans = ",".join(
        "%s:%d" % (proto, low) if low == high else "%s:%d-%d" % (proto, low, high)
        for proto, low, high in sorted(ports)
    )
    return effect + "|" + pairs + "|" + spans


def digest_for(direction="ingress", rules=RULES):
    parts = ["direction=" + direction] + sorted(entry_text(rule) for rule in rules)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def policy(direction="ingress", rules=RULES, digest=None, tail=""):
    body = "\n".join(["direction=" + direction, "rules=" + ";".join(rule_text(r) for r in rules)])
    if digest is None:
        digest = digest_for(direction, rules)
    return body + "\ndigest=" + digest + tail


CTX = {"direction": "ingress", "identity": "shop/frontend-7f9",
       "labels": {"app": "frontend", "tier": "web"}, "protocol": "TCP",
       "port": 80, "state": "draft", "event": "enforce"}


def test_policy_structure_and_limits() -> None:
    parsed = parse_policy(policy())
    assert parsed["direction"] == "ingress"
    assert parsed["rules"][0]["selector"] == (("app", "frontend"), ("tier", "web"))
    assert parsed["rules"][0]["ports"] == (("TCP", 80, 80), ("TCP", 8080, 8090))
    with pytest.raises(ValueError):
        parse_policy(policy(direction="inbound"))
    with pytest.raises(ValueError):
        parse_policy(policy(rules=(("allow", (("app", "web"),), (("TCP", 80, 80),)),
                                  ("allow", (("app", "web"),), (("TCP", 80, 80),)))))
    with pytest.raises(ValueError):
        parse_policy(policy(rules=(("allow", (("app", "web"),), (("tcp", 80, 80),)),)))
    with pytest.raises(ValueError):
        parse_policy(policy(rules=(("allow", (("app", "web"),), (("TCP", 90, 80),)),)))
    with pytest.raises(ValueError):
        parse_policy(policy(rules=(("allow", (("app", "web"),), (("TCP", 0, 0),)),)))
    with pytest.raises(ValueError):
        parse_policy(policy(tail="\nextra=1\nmore=2"))
    nine = tuple(("allow", (("app", "a%d" % index),), (("TCP", 100 + index, 100 + index),))
                 for index in range(9))
    with pytest.raises(ValueError):
        parse_policy(policy(rules=nine))


def test_selector_folds_keys_and_sorts() -> None:
    assert parse_selector("App=frontend") == (("app", "frontend"),)
    assert parse_selector("tier=web,app=frontend") == (("app", "frontend"), ("tier", "web"))
    assert parse_selector("app=*") == (("app", "*"),)
    with pytest.raises(ValueError):
        parse_selector("app=frontend,app=web")
    with pytest.raises(ValueError):
        parse_selector("=web")
    with pytest.raises(ValueError):
        parse_selector("app=")


def test_identity_is_namespace_slash_name() -> None:
    assert normalize_identity(" Shop/Frontend-7F9 ") == "shop/frontend-7f9"
    assert normalize_identity("kube-system/coredns-0") == "kube-system/coredns-0"
    for bad in ("shop", "shop/", "/frontend", "shop/a/b", "shop/Front_End",
                "-shop/frontend", "shop/frontend-", "shop/" + "a" * 64):
        with pytest.raises(ValueError):
            normalize_identity(bad)


def test_endpoint_wildcards_and_verdicts() -> None:
    assert endpoint_match((("app", "frontend"),), {"app": "frontend", "tier": "web"}) is True
    assert endpoint_match((("app", "*"),), {"app": "anything"}) is True
    assert endpoint_match((("app", "frontend"),), {"tier": "web"}) is False
    parsed = parse_policy(policy())
    labels = {"app": "frontend", "tier": "web"}
    assert decide(parsed, labels, "tcp", 80) == "allow"
    assert decide(parsed, labels, "TCP", 8085) == "allow"
    assert decide(parsed, labels, "TCP", 8091) == "deny"
    assert decide(parsed, {"app": "attacker"}, "TCP", 22) == "deny"
    assert decide(parsed, {"app": "other"}, "TCP", 80) == "deny"
    with pytest.raises(ValueError):
        decide(parsed, labels, "ICMP", 80)


def test_digest_state_and_pipeline() -> None:
    first = parse_policy(policy(rules=RULES))
    second = parse_policy(policy(rules=tuple(reversed(RULES))))
    assert policy_digest(first) == policy_digest(second)
    assert verify_digest(first, first["digest"]) is True
    assert verify_digest(first, first["digest"].upper()) is True
    flipped = first["digest"][:-1] + ("0" if first["digest"][-1] != "0" else "1")
    assert verify_digest(first, flipped) is False
    assert apply_state("draft", "enforce") == "enforced"
    with pytest.raises(ValueError):
        apply_state("revoked", "enforce")
    out = evaluate(policy(), dict(CTX, digest=digest_for()))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "identity": "shop/frontend-7f9",
        "direction": "ingress",
        "digest_ok": True,
        "state": "enforced",
    }