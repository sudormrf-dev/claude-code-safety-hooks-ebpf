"""Benchmark: hook dispatch throughput."""

from __future__ import annotations

import time

from src.hooks.events import EventKind, HookEvent
from src.hooks.policies import PolicyEngine, default_safety_rules
from src.hooks.registry import HookRegistry


def bench_dispatch(n: int = 100_000) -> None:
    engine = PolicyEngine()
    for rule in default_safety_rules():
        engine.add_rule(rule)
    registry = HookRegistry(engine)
    event = HookEvent(kind=EventKind.FILE_WRITE, path="/tmp/x")
    start = time.perf_counter()
    for _ in range(n):
        registry.dispatch(event)
    elapsed = time.perf_counter() - start
    print(f"{n} dispatches in {elapsed:.3f}s ({n / elapsed:.0f} ops/s)")


if __name__ == "__main__":
    bench_dispatch()
