"""Tests for HookRegistry dispatch and stats."""

from __future__ import annotations

from src.hooks.events import Decision, EventKind, HookEvent, PolicyResult
from src.hooks.policies import PolicyEngine, PolicyRule
from src.hooks.registry import HookRegistry


def _make_registry(default: Decision = Decision.ALLOW) -> HookRegistry:
    engine = PolicyEngine(default=default)
    return HookRegistry(engine)


def test_dispatch_returns_default_allow() -> None:
    registry = _make_registry()
    event = HookEvent(kind=EventKind.FILE_READ, path="/tmp/x")
    result = registry.dispatch(event)
    assert result.decision == Decision.ALLOW


def test_dispatch_deny_rule() -> None:
    engine = PolicyEngine()
    engine.add_rule(PolicyRule(
        "block-etc", {EventKind.FILE_WRITE}, Decision.DENY, path_prefixes=["/etc/"]
    ))
    registry = HookRegistry(engine)
    result = registry.dispatch(HookEvent(kind=EventKind.FILE_WRITE, path="/etc/shadow"))
    assert result.is_denied is True


def test_handler_called_on_dispatch() -> None:
    registry = _make_registry()
    called: list[tuple[HookEvent, PolicyResult]] = []
    registry.on(EventKind.FILE_READ, lambda e, r: called.append((e, r)))
    event = HookEvent(kind=EventKind.FILE_READ, path="/tmp/x")
    registry.dispatch(event)
    assert len(called) == 1
    assert called[0][0] is event


def test_handler_not_called_for_other_kind() -> None:
    registry = _make_registry()
    called: list[object] = []
    registry.on(EventKind.FILE_WRITE, lambda e, r: called.append(e))
    registry.dispatch(HookEvent(kind=EventKind.FILE_READ))
    assert called == []


def test_multiple_handlers_same_kind() -> None:
    registry = _make_registry()
    log: list[int] = []
    registry.on(EventKind.TOOL_CALL, lambda e, r: log.append(1))
    registry.on(EventKind.TOOL_CALL, lambda e, r: log.append(2))
    registry.dispatch(HookEvent(kind=EventKind.TOOL_CALL))
    assert log == [1, 2]


def test_stats_count_allow() -> None:
    registry = _make_registry(Decision.ALLOW)
    registry.dispatch(HookEvent(kind=EventKind.FILE_READ))
    assert registry.stats()["allow"] == 1


def test_stats_count_deny() -> None:
    engine = PolicyEngine()
    engine.add_rule(PolicyRule("block", {EventKind.FILE_WRITE}, Decision.DENY))
    registry = HookRegistry(engine)
    registry.dispatch(HookEvent(kind=EventKind.FILE_WRITE))
    assert registry.stats()["deny"] == 1


def test_stats_count_audit() -> None:
    engine = PolicyEngine()
    engine.add_rule(PolicyRule("audit", {EventKind.TOOL_CALL}, Decision.AUDIT))
    registry = HookRegistry(engine)
    registry.dispatch(HookEvent(kind=EventKind.TOOL_CALL))
    assert registry.stats()["audit"] == 1


def test_is_blocked_true() -> None:
    engine = PolicyEngine()
    engine.add_rule(PolicyRule("block", {EventKind.FILE_WRITE}, Decision.DENY,
                               path_prefixes=["/etc/"]))
    registry = HookRegistry(engine)
    assert registry.is_blocked(HookEvent(kind=EventKind.FILE_WRITE, path="/etc/passwd")) is True


def test_is_blocked_false() -> None:
    registry = _make_registry(Decision.ALLOW)
    assert registry.is_blocked(HookEvent(kind=EventKind.FILE_READ)) is False
