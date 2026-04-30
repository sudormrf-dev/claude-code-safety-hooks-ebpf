# claude-code-safety-hooks-ebpf

eBPF-inspired safety hooks for Claude Code: event interception, policy enforcement, and audit trails — pure Python, no kernel dependency.

## Features

- **Events**: `HookEvent` with kind, path, command, url metadata
- **Policies**: `PolicyRule` with path prefixes, blocked commands, URL filters; `PolicyEngine` with ordered rule evaluation
- **Registry**: `HookRegistry` dispatching events to handlers with per-kind subscriptions
- **Audit Trail**: Append-only log with NDJSON export and decision summary
- **Default rules**: Baseline safety rules (block /etc writes, audit /home, block dangerous commands)

## Usage

```python
from src.hooks.events import EventKind, HookEvent
from src.hooks.policies import PolicyEngine, default_safety_rules
from src.hooks.registry import HookRegistry

engine = PolicyEngine()
for rule in default_safety_rules():
    engine.add_rule(rule)

registry = HookRegistry(engine)
result = registry.dispatch(HookEvent(kind=EventKind.FILE_WRITE, path="/etc/passwd"))
print(result.decision)  # deny
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov=src --cov=patterns
ruff check .
mypy --strict src patterns
bandit -r src patterns
```
