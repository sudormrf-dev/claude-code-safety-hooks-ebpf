"""Audit trail pattern: persistent log of all hook decisions."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.hooks.events import HookEvent, PolicyResult


@dataclass
class AuditEntry:
    """A single timestamped record in the audit trail."""

    timestamp: float
    event_kind: str
    path: str
    command: str
    url: str
    decision: str
    rule_name: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dict."""
        return {
            "timestamp": self.timestamp,
            "event_kind": self.event_kind,
            "path": self.path,
            "command": self.command,
            "url": self.url,
            "decision": self.decision,
            "rule_name": self.rule_name,
            "reason": self.reason,
        }

    def to_json(self) -> str:
        """Serialise to JSON string."""
        return json.dumps(self.to_dict())


class AuditTrail:
    """Append-only log of hook decisions for compliance and forensics.

    Example::

        trail = AuditTrail(max_entries=1000)
        trail.record(event, result)
        denied = trail.filter_by_decision("deny")

    """

    def __init__(self, max_entries: int = 10_000) -> None:
        """Initialise the audit trail.

        Args:
            max_entries: Maximum entries to keep in memory (oldest evicted).

        """
        self._entries: list[AuditEntry] = []
        self._max = max_entries

    def record(self, event: HookEvent, result: PolicyResult) -> None:
        """Append an entry for the given event and result.

        Args:
            event: The hook event that was evaluated.
            result: The policy decision for that event.

        """
        entry = AuditEntry(
            timestamp=time.time(),
            event_kind=event.kind.value,
            path=event.path,
            command=event.command,
            url=event.url,
            decision=result.decision.value,
            rule_name=result.rule_name,
            reason=result.reason,
        )
        self._entries.append(entry)
        if len(self._entries) > self._max:
            self._entries.pop(0)

    def filter_by_decision(self, decision: str) -> list[AuditEntry]:
        """Return entries matching a specific decision string.

        Args:
            decision: One of "allow", "deny", "audit".

        Returns:
            Filtered list of AuditEntry.

        """
        return [e for e in self._entries if e.decision == decision]

    def to_ndjson(self) -> str:
        """Serialise all entries to newline-delimited JSON.

        Returns:
            NDJSON string.

        """
        return "\n".join(e.to_json() for e in self._entries)

    @property
    def size(self) -> int:
        """Number of entries in the trail."""
        return len(self._entries)

    def summary(self) -> dict[str, int]:
        """Return counts per decision type.

        Returns:
            Dict mapping decision name to count.

        """
        result: dict[str, int] = {}
        for entry in self._entries:
            result[entry.decision] = result.get(entry.decision, 0) + 1
        return result
