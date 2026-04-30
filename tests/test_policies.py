"""Tests for PolicyRule, PolicyEngine, and default_safety_rules."""

from __future__ import annotations

from src.hooks.events import Decision, EventKind, HookEvent
from src.hooks.policies import PolicyEngine, PolicyRule, default_safety_rules


def _write_event(path: str) -> HookEvent:
    return HookEvent(kind=EventKind.FILE_WRITE, path=path)


def _exec_event(command: str) -> HookEvent:
    return HookEvent(kind=EventKind.SUBPROCESS_EXEC, command=command)


def _net_event(url: str) -> HookEvent:
    return HookEvent(kind=EventKind.NETWORK_REQUEST, url=url)


def test_rule_matches_kind_and_prefix() -> None:
    rule = PolicyRule(
        name="test",
        kinds={EventKind.FILE_WRITE},
        path_prefixes=["/etc/"],
        decision=Decision.DENY,
    )
    assert rule.matches(_write_event("/etc/passwd")) is True


def test_rule_no_match_wrong_kind() -> None:
    rule = PolicyRule(
        name="test",
        kinds={EventKind.FILE_READ},
        path_prefixes=["/etc/"],
        decision=Decision.DENY,
    )
    assert rule.matches(_write_event("/etc/passwd")) is False


def test_rule_no_match_wrong_prefix() -> None:
    rule = PolicyRule(
        name="test",
        kinds={EventKind.FILE_WRITE},
        path_prefixes=["/etc/"],
        decision=Decision.DENY,
    )
    assert rule.matches(_write_event("/home/user/file")) is False


def test_rule_evaluate_returns_result_on_match() -> None:
    rule = PolicyRule(
        name="deny-etc",
        kinds={EventKind.FILE_WRITE},
        path_prefixes=["/etc/"],
        decision=Decision.DENY,
        reason="Protected path",
    )
    result = rule.evaluate(_write_event("/etc/hosts"))
    assert result is not None
    assert result.decision == Decision.DENY
    assert result.rule_name == "deny-etc"
    assert result.reason == "Protected path"


def test_rule_evaluate_returns_none_on_no_match() -> None:
    rule = PolicyRule(
        name="deny-etc",
        kinds={EventKind.FILE_WRITE},
        path_prefixes=["/etc/"],
        decision=Decision.DENY,
    )
    assert rule.evaluate(_write_event("/tmp/safe")) is None


def test_rule_blocked_commands() -> None:
    rule = PolicyRule(
        name="block-rm",
        kinds={EventKind.SUBPROCESS_EXEC},
        blocked_commands=["rm"],
        decision=Decision.DENY,
    )
    assert rule.matches(_exec_event("rm")) is True
    assert rule.matches(_exec_event("ls")) is False


def test_rule_blocked_url_prefixes() -> None:
    rule = PolicyRule(
        name="audit-http",
        kinds={EventKind.NETWORK_REQUEST},
        blocked_url_prefixes=["http://"],
        decision=Decision.AUDIT,
    )
    assert rule.matches(_net_event("http://example.com")) is True
    assert rule.matches(_net_event("ftp://example.com")) is False


def test_engine_first_matching_rule_wins() -> None:
    engine = PolicyEngine()
    engine.add_rule(PolicyRule("r1", {EventKind.FILE_WRITE}, Decision.DENY,
                               path_prefixes=["/etc/"]))
    engine.add_rule(PolicyRule("r2", {EventKind.FILE_WRITE}, Decision.ALLOW,
                               path_prefixes=["/etc/"]))
    result = engine.evaluate(_write_event("/etc/passwd"))
    assert result.rule_name == "r1"
    assert result.decision == Decision.DENY


def test_engine_default_allow_on_no_match() -> None:
    engine = PolicyEngine(default=Decision.ALLOW)
    result = engine.evaluate(_write_event("/tmp/safe"))
    assert result.decision == Decision.ALLOW
    assert result.rule_name == "__default__"


def test_engine_default_deny() -> None:
    engine = PolicyEngine(default=Decision.DENY)
    result = engine.evaluate(HookEvent(kind=EventKind.TOOL_CALL))
    assert result.decision == Decision.DENY


def test_engine_rule_count() -> None:
    engine = PolicyEngine()
    assert engine.rule_count == 0
    engine.add_rule(PolicyRule("r", {EventKind.FILE_READ}, Decision.ALLOW))
    assert engine.rule_count == 1


def test_default_safety_rules_block_system_writes() -> None:
    engine = PolicyEngine()
    for rule in default_safety_rules():
        engine.add_rule(rule)
    assert engine.evaluate(_write_event("/etc/passwd")).decision == Decision.DENY
    assert engine.evaluate(_write_event("/boot/grub")).decision == Decision.DENY


def test_default_safety_rules_audit_home() -> None:
    engine = PolicyEngine()
    for rule in default_safety_rules():
        engine.add_rule(rule)
    result = engine.evaluate(_write_event("/home/user/file.txt"))
    assert result.decision == Decision.AUDIT


def test_default_safety_rules_block_dangerous_cmds() -> None:
    engine = PolicyEngine()
    for rule in default_safety_rules():
        engine.add_rule(rule)
    assert engine.evaluate(_exec_event("rm")).decision == Decision.DENY
    assert engine.evaluate(_exec_event("dd")).decision == Decision.DENY
