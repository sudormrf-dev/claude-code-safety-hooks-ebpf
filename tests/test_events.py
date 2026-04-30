"""Tests for HookEvent and PolicyResult."""

from __future__ import annotations

from src.hooks.events import Decision, EventKind, HookEvent, PolicyResult


def test_hook_event_defaults() -> None:
    e = HookEvent(kind=EventKind.FILE_READ)
    assert e.path == ""
    assert e.command == ""
    assert e.metadata == {}


def test_matches_path_prefix_true() -> None:
    e = HookEvent(kind=EventKind.FILE_WRITE, path="/etc/passwd")
    assert e.matches_path_prefix("/etc/") is True


def test_matches_path_prefix_false() -> None:
    e = HookEvent(kind=EventKind.FILE_WRITE, path="/home/user/file")
    assert e.matches_path_prefix("/etc/") is False


def test_matches_path_prefix_empty() -> None:
    e = HookEvent(kind=EventKind.FILE_READ, path="")
    assert e.matches_path_prefix("") is True


def test_event_kind_enum() -> None:
    assert EventKind.FILE_READ.value == "file_read"
    assert EventKind.SUBPROCESS_EXEC.value == "subprocess_exec"
    assert EventKind.NETWORK_REQUEST.value == "network_request"


def test_decision_enum() -> None:
    assert Decision.ALLOW.value == "allow"
    assert Decision.DENY.value == "deny"
    assert Decision.AUDIT.value == "audit"


def test_policy_result_is_denied_true() -> None:
    r = PolicyResult(decision=Decision.DENY, rule_name="test")
    assert r.is_denied is True


def test_policy_result_is_denied_false() -> None:
    r = PolicyResult(decision=Decision.ALLOW, rule_name="test")
    assert r.is_denied is False


def test_policy_result_audit_not_denied() -> None:
    r = PolicyResult(decision=Decision.AUDIT, rule_name="test")
    assert r.is_denied is False
