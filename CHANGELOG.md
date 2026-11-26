# Changelog

## 0.2.0 — unreleased
- Security review fixes:
  - the state folder can no longer be reached through a wildcard or a half-built path (`sec*`, `'secu'+'rity'`), which let the main chat record its own verdict and confirmation;
  - the hook scripts, the reviewer's instructions (also a project-level namesake) and the gate's entries in `settings.json` are protected from the file tools and from shell commands; `disableAllHooks` is refused;
  - a missing or broken `seclib.py` now blocks installs instead of silently disabling the gate;
  - disguised commands are recognised: quotes inside a word, `$VAR install`, `${IFS}`, `bash -lc`, `python -c` / `node -e`, `xargs`, anything piped into a bare shell, `curl … | sudo bash`, download-then-run, `git -C … clone`;
  - more installers: `uv add`, `uv run --with`, `pipx run`, `poetry add`, `conda`, `npm create`, `bun x`, `cargo add`, `go get` / `go run pkg@v`, `brew upgrade|reinstall|bundle`, `mas`, `port`, `apt-get`, VS Code / `gh` extensions, plugin marketplaces;
  - the `pip install -r <file>` / `-e .` exemption is exact — nothing can ride along; it is now documented;
  - autostart and startup files are reviewed when written by Write/Edit too (LaunchAgents, shell rc files, `.mcp.json`, `~/.claude.json`, `authorized_keys`), plus `crontab <file>` and `launchctl submit`;
  - MCP tools (`mcp__*`) go through the same rules;
  - the reviewer reads the command from the journal; `verdict.py` and the confirmation print the command they apply to; a file lock stops two parallel calls from sharing a check number;
  - journal folder is 0700 and its files 0600; commands longer than 50 000 characters are refused unread;
  - watcher: many more locations, replaced programs, shell startup files, MCP server list; signed snapshot, missing or edited snapshot is reported;
  - installer: upgrades old hook entries, keeps a copy of gate files it overwrites, never touches a namesake hook of another tool, refuses odd `settings.json` shapes cleanly;
  - README: honest limits; CI actions pinned to commit hashes.
- After-the-fact alarm: `security-watch.py` (PostToolUse) reports new items in install/autostart locations.
- Fix: the folder-protection rule no longer blocks `cd` into folders that merely contain the word "security" (e.g. this repo).
- README: how to pair the gate with the Claude Code sandbox.
- Every verdict, green included, needs one user confirmation (red needs two).
- `state.json` is HMAC-signed (key in `~/.claude/security/.key`, 0600); a hand-edited journal freezes all checks.
- Agent prompt and hook messages in English; the agent answers in the user's language.
- Verdicts are accepted only from the `security-master` subagent (`agent_type` in hook input).
- `verdict.py` exception is an exact match: no chained commands, pipes, redirects or `$(…)`.
- Any command mentioning `~/.claude/security` or `state.json` is blocked; Edit/Write/MultiEdit/NotebookEdit into that folder are blocked.
- Confirmations before a verdict don't count; a verdict resets collected confirmations; a confirmation must be the whole message.
- New patterns: `bash|sh|source <(curl …)`, `pip3.x`, `bunx`, `npm exec`, `pnpm/yarn dlx`, `deno run <url>`, `docker/podman run|pull`, `git submodule add`.
- Installer: `--dry-run`, `--uninstall [--purge]`, backups are never overwritten, Python 3.8+ check, atomic settings write.
- Tests (`tests/test_gate.py`) and CI on Linux/macOS, Python 3.8/3.12.

## 0.1.0
- First version: PreToolUse gate, `security-master` agent, `verdict.py`, owner confirmations.
