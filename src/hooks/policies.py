"""Policy rule definitions for Claude Code safety hooks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from src.hooks.events import Decision, EventKind, PolicyResult

if TYPE_CHECKING:
    from src.hooks.events import HookEvent


@dataclass
class PolicyRule:
    """A single named rule that evaluates HookEvents.

    Example::

        rule = PolicyRule(
            name="block-etc-writes",
            kinds={EventKind.FILE_WRITE},
            path_prefixes=["/etc/"],
            decision=Decision.DENY,
            reason="Write to /etc is forbidden",
        )

    """

    name: str
    kinds: set[EventKind]
    decision: Decision
    path_prefixes: list[str] = field(default_factory=list)
    blocked_commands: list[str] = field(default_factory=list)
    blocked_url_prefixes: list[str] = field(default_factory=list)
    reason: str = ""

    def matches(self, event: HookEvent) -> bool:
        """Return True if this rule applies to event.

        Args:
            event: The hook event to test.

        Returns:
            True if all applicable conditions match.

        """
        if event.kind not in self.kinds:
            return False
        if self.path_prefixes and not any(
            event.matches_path_prefix(p) for p in self.path_prefixes
        ):
            return False
        if self.blocked_commands and event.command not in self.blocked_commands:
            return False
        return not self.blocked_url_prefixes or any(
            event.url.startswith(p) for p in self.blocked_url_prefixes
        )

    def evaluate(self, event: HookEvent) -> PolicyResult | None:
        """Return a PolicyResult if this rule matches, else None.

        Args:
            event: Event to evaluate.

        Returns:
            PolicyResult on match, None otherwise.

        """
        if not self.matches(event):
            return None
        return PolicyResult(
            decision=self.decision,
            rule_name=self.name,
            reason=self.reason,
        )


class PolicyEngine:
    """Evaluates a sequence of rules, returning the first matching decision.

    Example::

        engine = PolicyEngine(default=Decision.ALLOW)
        engine.add_rule(PolicyRule("deny-etc", {EventKind.FILE_WRITE}, ...))
        result = engine.evaluate(event)

    """

    def __init__(self, default: Decision = Decision.ALLOW) -> None:
        """Initialise the engine.

        Args:
            default: Decision returned when no rule matches.

        """
        self._rules: list[PolicyRule] = []
        self._default = default

    def add_rule(self, rule: PolicyRule) -> None:
        """Append a rule to the evaluation chain.

        Args:
            rule: PolicyRule to add.

        """
        self._rules.append(rule)

    def evaluate(self, event: HookEvent) -> PolicyResult:
        """Evaluate event against all rules in order.

        Args:
            event: HookEvent to assess.

        Returns:
            PolicyResult from the first matching rule, or default ALLOW.

        """
        for rule in self._rules:
            result = rule.evaluate(event)
            if result is not None:
                return result
        return PolicyResult(
            decision=self._default,
            rule_name="__default__",
            reason="no matching rule",
        )

    @property
    def rule_count(self) -> int:
        """Number of registered rules."""
        return len(self._rules)


def default_safety_rules() -> list[PolicyRule]:
    """Return a baseline rule set for Claude Code safety.

    Returns:
        List of PolicyRule with common restrictions.

    """
    return [
        PolicyRule(
            name="block-system-writes",
            kinds={EventKind.FILE_WRITE},
            path_prefixes=["/etc/", "/boot/", "/sys/", "/proc/"],
            decision=Decision.DENY,
            reason="System directory writes are blocked",
        ),
        PolicyRule(
            name="audit-home-writes",
            kinds={EventKind.FILE_WRITE},
            path_prefixes=["/home/"],
            decision=Decision.AUDIT,
            reason="Home directory writes are audited",
        ),
        PolicyRule(
            name="block-dangerous-commands",
            kinds={EventKind.SUBPROCESS_EXEC},
            blocked_commands=["rm", "mkfs", "dd", "shred"],
            decision=Decision.DENY,
            reason="Destructive commands are blocked",
        ),
        PolicyRule(
            name="audit-network",
            kinds={EventKind.NETWORK_REQUEST},
            blocked_url_prefixes=["http://", "https://"],
            decision=Decision.AUDIT,
            reason="All network requests are audited",
        ),
    ]
