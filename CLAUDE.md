# claude-code-safety-hooks-ebpf — CLAUDE.md

## Project
eBPF-inspired safety hook system for Claude Code. Pure Python — models Linux LSM hook patterns without kernel dependencies.

## Rules
- `ruff select=ALL` — see pyproject.toml
- `mypy --strict`
- `bandit` skips: B101, B310, B404, B603, B607
- No EN dashes in docstrings (RUF002)
- `patterns/__init__.py` required for test imports
- TC001 in tests/* per-file-ignores (application imports used as type hints in fixtures)
