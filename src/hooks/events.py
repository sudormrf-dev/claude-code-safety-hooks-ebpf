"""Hook event types for Claude Code safety monitoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class EventKind(StrEnum):
    """Category of operation being monitored."""

    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    SUBPROCESS_EXEC = "subprocess_exec"
    NETWORK_REQUEST = "network_request"
    TOOL_CALL = "tool_call"


class Decision(StrEnum):
    """Policy enforcement decision."""

    ALLOW = "allow"
    DENY = "deny"
    AUDIT = "audit"


@dataclass
class HookEvent:
    """A single observable operation emitted by Claude Code.

    Example::

        event = HookEvent(
            kind=EventKind.FILE_WRITE,
            path="/etc/passwd",
            metadata={"size": 1024},
        )

    """

    kind: EventKind
    path: str = ""
    command: str = ""
    url: str = ""
    tool_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def matches_path_prefix(self, prefix: str) -> bool:
        """Return True if this event's path starts with prefix.

        Args:
            prefix: Path prefix to test against.

        Returns:
            True if path starts with prefix.

        """
        return self.path.startswith(prefix)


@dataclass
class PolicyResult:
    """Result of evaluating a HookEvent against a policy rule set."""

    decision: Decision
    rule_name: str
    reason: str = ""

    @property
    def is_denied(self) -> bool:
        """Return True if this result blocks the operation."""
        return self.decision == Decision.DENY
