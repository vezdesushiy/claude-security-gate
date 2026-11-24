# Changelog

## 0.2.0 — unreleased
- Verdicts are accepted only from the `security-master` subagent (`agent_type` in hook input).
- `verdict.py` exception is an exact match: no chained commands, pipes, redirects or `$(…)`.
- Any command mentioning `~/.claude/security` or `state.json` is blocked; Edit/Write/MultiEdit/NotebookEdit into that folder are blocked.
- Confirmations before a verdict don't count; a verdict resets collected confirmations; a confirmation must be the whole message.
- New patterns: `bash|sh|source <(curl …)`, `pip3.x`, `bunx`, `npm exec`, `pnpm/yarn dlx`, `deno run <url>`, `docker/podman run|pull`, `git submodule add`.
- Installer: `--dry-run`, `--uninstall [--purge]`, backups are never overwritten, Python 3.8+ check, atomic settings write.
- Tests (`tests/test_gate.py`) and CI on Linux/macOS, Python 3.8/3.12.

## 0.1.0
- First version: PreToolUse gate, `security-master` agent, `verdict.py`, owner confirmations.
