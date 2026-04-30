"""Basic usage: set up safety hooks and dispatch events."""

from __future__ import annotations

from patterns.audit_trail import AuditTrail
from src.hooks.events import EventKind, HookEvent
from src.hooks.policies import PolicyEngine, default_safety_rules
from src.hooks.registry import HookRegistry


def main() -> None:
    engine = PolicyEngine()
    for rule in default_safety_rules():
        engine.add_rule(rule)

    trail = AuditTrail()
    registry = HookRegistry(engine)
    registry.on(EventKind.FILE_WRITE, trail.record)
    registry.on(EventKind.SUBPROCESS_EXEC, trail.record)

    events = [
        HookEvent(kind=EventKind.FILE_WRITE, path="/etc/passwd"),
        HookEvent(kind=EventKind.FILE_WRITE, path="/home/user/notes.txt"),
        HookEvent(kind=EventKind.SUBPROCESS_EXEC, command="rm"),
        HookEvent(kind=EventKind.FILE_READ, path="/tmp/safe"),
    ]
    for event in events:
        result = registry.dispatch(event)
        print(f"{event.kind.value:20s} -> {result.decision.value:6s} ({result.rule_name})")

    print(f"\nStats: {registry.stats()}")
    print(f"Audit trail: {trail.summary()}")


if __name__ == "__main__":
    main()
