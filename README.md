# claude-security-gate

A security gate for [Claude Code](https://claude.com/claude-code): before Claude installs or runs third-party code on your machine, a dedicated `security-master` agent reviews it and gives a green / yellow / red verdict. Risky installs need your explicit confirmation — typed by you, not by the model.

## What it catches

`pip/uv/pipx install`, `npm/pnpm/yarn/bun add`, `npx`, `uvx`, `brew install/tap`, `gem/cargo/go install`, `git clone`, `curl | sh`, `curl | python`, `claude mcp add`, `claude plugin install`, `launchctl load`, and writes into `LaunchAgents/LaunchDaemons`.

## How it works

1. Claude runs a risky command → the `PreToolUse` hook blocks it and opens check **#N**.
2. Claude launches the `security-master` agent. It looks up the package (PyPI / npm / GitHub), reads install scripts without running them, and records a verdict with `verdict.py`.
3. Claude repeats the exact command:
   - 🟢 green — runs;
   - 🟡 yellow — you send one message `Accept risk N` (or `Принимаю риск N`);
   - 🔴 red — you send that message **twice**, as two separate messages.
4. Confirmations are recorded by a `UserPromptSubmit` hook from *your* messages only. The hook blocks the model from editing the state file (see Limits), and a verdict can't be lowered.

Everything is logged to `~/.claude/security/risk-log.md`. The log stores full command text, including any tokens typed into a command — keep it private, never publish it.

## Install

```bash
git clone https://github.com/<you>/claude-security-gate
cd claude-security-gate
python3 install.py
```

Step-by-step guide (EN/RU): [INSTALL.md](INSTALL.md).

The installer copies files into `~/.claude/` and adds two hooks to `~/.claude/settings.json` (a timestamped backup is made first). Restart Claude Code afterwards.

Requirements: Python 3.8+, macOS or Linux. The agent uses the `opus` model by default — change `model:` in `agents/security-master.md` if you like.

## Limits

This is a speed bump, not a sandbox. Pattern matching can be bypassed (e.g. a command assembled from variables, or code downloaded and run by an already-installed tool). The state file is protected by text matching only, so a determined model could still bypass it. The agent's prompt is in Russian; it answers in Russian unless you edit it.

## Uninstall

Delete the two hook entries from `~/.claude/settings.json` and the files `agents/security-master.md`, `hooks/security-gate.py`, `hooks/security-confirm.py`, `security/` in `~/.claude/`.

## License

MIT
