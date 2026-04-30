"""Hook registry: dispatch events to handlers and policy engine."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from src.hooks.events import Decision, EventKind, HookEvent, PolicyResult

if TYPE_CHECKING:
    from src.hooks.policies import PolicyEngine

logger = logging.getLogger(__name__)

HandlerFn = Callable[[HookEvent, PolicyResult], None]


class HookRegistry:
    """Central dispatcher: routes events through a PolicyEngine and calls handlers.

    Example::

        registry = HookRegistry(engine)
        registry.on(EventKind.FILE_WRITE, my_audit_handler)
        result = registry.dispatch(event)

    """

    def __init__(self, engine: PolicyEngine) -> None:
        """Initialise the registry.

        Args:
            engine: PolicyEngine used to evaluate every dispatched event.

        """
        self._engine = engine
        self._handlers: dict[EventKind, list[HandlerFn]] = {}
        self._stats: dict[str, int] = {"allow": 0, "deny": 0, "audit": 0}

    def on(self, kind: EventKind, handler: HandlerFn) -> None:
        """Register a handler for a specific event kind.

        Args:
            kind: EventKind to subscribe to.
            handler: Callable(event, result) invoked after policy evaluation.

        """
        self._handlers.setdefault(kind, []).append(handler)

    def dispatch(self, event: HookEvent) -> PolicyResult:
        """Evaluate event and invoke registered handlers.

        Args:
            event: HookEvent to process.

        Returns:
            PolicyResult with the decision.

        """
        result = self._engine.evaluate(event)
        decision_key = result.decision.value
        if decision_key in self._stats:
            self._stats[decision_key] += 1

        logger.debug(
            "Hook %s → %s (%s)",
            event.kind.value,
            result.decision.value,
            result.rule_name,
        )

        for handler in self._handlers.get(event.kind, []):
            handler(event, result)

        return result

    def stats(self) -> dict[str, Any]:
        """Return cumulative decision counts.

        Returns:
            Dict with allowed, denied, audited counts.

        """
        return dict(self._stats)

    def is_blocked(self, event: HookEvent) -> bool:
        """Check if event would be denied by the policy engine.

        Args:
            event: Event to test.

        Returns:
            True if PolicyEngine would deny this event.

        """
        return self._engine.evaluate(event).decision == Decision.DENY
