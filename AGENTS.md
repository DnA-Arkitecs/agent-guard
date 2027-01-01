# AGENTS.md — agent-guard

## Commands
- Run full test suite: `python -m pytest -q`
- Run benchmark: `python -m agent_guard --benchmark`
- Run MCP stdio server: `python -m agent_guard mcp`

## Invariants
- Zero third-party runtime dependencies (Python 3.9+ standard library only).
- Fail closed by default: exceptions inside `Guard.check` or `run_hook` deny execution unless `--fail-open` is explicitly passed.
- Every confirmed bypass or false positive must be locked as a regression test in `test_agent_guard.py` or `test_mcp_and_canary.py`.
