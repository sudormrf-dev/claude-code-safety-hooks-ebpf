"""Tests for AuditTrail pattern."""

from __future__ import annotations

import json

from patterns.audit_trail import AuditTrail
from src.hooks.events import Decision, EventKind, HookEvent, PolicyResult


def _make_event(kind: EventKind = EventKind.FILE_WRITE, path: str = "/tmp/x") -> HookEvent:
    return HookEvent(kind=kind, path=path)


def _make_result(decision: Decision, rule: str = "r") -> PolicyResult:
    return PolicyResult(decision=decision, rule_name=rule, reason="test")


def test_record_increments_size() -> None:
    trail = AuditTrail()
    trail.record(_make_event(), _make_result(Decision.ALLOW))
    assert trail.size == 1


def test_filter_by_decision_deny() -> None:
    trail = AuditTrail()
    trail.record(_make_event(), _make_result(Decision.DENY))
    trail.record(_make_event(), _make_result(Decision.ALLOW))
    denied = trail.filter_by_decision("deny")
    assert len(denied) == 1
    assert denied[0].decision == "deny"


def test_filter_by_decision_empty() -> None:
    trail = AuditTrail()
    assert trail.filter_by_decision("deny") == []


def test_max_entries_evicts_oldest() -> None:
    trail = AuditTrail(max_entries=3)
    for _ in range(5):
        trail.record(_make_event(), _make_result(Decision.ALLOW))
    assert trail.size == 3


def test_to_ndjson_valid() -> None:
    trail = AuditTrail()
    trail.record(_make_event(path="/etc/hosts"), _make_result(Decision.DENY, "block-etc"))
    ndjson = trail.to_ndjson()
    rows = [json.loads(line) for line in ndjson.splitlines()]
    assert len(rows) == 1
    assert rows[0]["decision"] == "deny"
    assert rows[0]["path"] == "/etc/hosts"
    assert rows[0]["rule_name"] == "block-etc"


def test_to_ndjson_empty() -> None:
    assert AuditTrail().to_ndjson() == ""


def test_summary_counts() -> None:
    trail = AuditTrail()
    trail.record(_make_event(), _make_result(Decision.ALLOW))
    trail.record(_make_event(), _make_result(Decision.ALLOW))
    trail.record(_make_event(), _make_result(Decision.DENY))
    trail.record(_make_event(), _make_result(Decision.AUDIT))
    s = trail.summary()
    assert s["allow"] == 2
    assert s["deny"] == 1
    assert s["audit"] == 1


def test_entry_to_dict_fields() -> None:
    trail = AuditTrail()
    trail.record(
        HookEvent(kind=EventKind.SUBPROCESS_EXEC, command="rm"),
        PolicyResult(decision=Decision.DENY, rule_name="block-rm", reason="dangerous"),
    )
    entry = trail.filter_by_decision("deny")[0]
    d = entry.to_dict()
    assert d["event_kind"] == "subprocess_exec"
    assert d["command"] == "rm"
    assert d["reason"] == "dangerous"
    assert "timestamp" in d
