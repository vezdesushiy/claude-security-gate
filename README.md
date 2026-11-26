# claude-security-gate

A security gate for [Claude Code](https://claude.com/claude-code): before Claude installs or runs third-party code on your machine, a dedicated `security-master` agent reviews it and gives a green / yellow / red verdict. Nothing third-party runs without your explicit confirmation — even a green verdict waits for one message from you.

## What it catches

- Package installs: `pip` / `pip3.x` / `python -m pip` / `uv pip` / `pipx` / `uv tool install`, `npm` / `pnpm` / `yarn` / `bun add|install`, `gem` / `cargo` / `go install`, `brew install` / `brew tap`
- Run-without-install: `npx`, `uvx`, `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `deno run <url>`
- Remote scripts: `curl … | sh`, `curl … | python`, `bash <(curl …)`, `source <(curl …)`
- Foreign code in other forms: `git clone`, `git submodule add`, `docker run|pull`, `podman run|pull`, `claude mcp add`, `claude plugin install`
- Autostart: `launchctl load|bootstrap`, writes into `LaunchAgents` / `LaunchDaemons`

## How it works

1. Claude runs a risky command → the `PreToolUse` hook blocks it and opens check **#N**.
2. Claude launches the `security-master` subagent. It looks up the package (PyPI / npm / GitHub), reads install scripts without running them, and records a verdict with `verdict.py`.
3. Claude repeats the exact command:
   - 🟢 green and 🟡 yellow — you send one message that says only `Accept risk N` (or `Принимаю риск N`);
   - 🔴 red — you send that message **twice**, as two separate messages.
4. Each approval is one-time: running the same command again opens a new check.

Install:

```bash
git clone https://github.com/vezdesushiy/claude-security-gate
cd claude-security-gate
python3 install.py
```

Step-by-step guide (EN/RU) in [INSTALL.md](INSTALL.md).

## What it protects against the model itself

- **Verdicts.** `verdict.py` is accepted only when Claude Code reports that the call comes from the `security-master` subagent (the `agent_type` field of the hook input, set by Claude Code, not by the model). The main chat cannot hand itself a green light. The call must be one plain command — no `;`, `&&`, `|`, `>`, `$(…)` or line breaks.
- **Every verdict, green included, needs your confirmation**, so a fooled or impersonated reviewer still can't run anything on its own.
- **A verdict can't be lowered**, and confirmations given before the verdict don't count.
- **Signed journal.** `state.json` carries an HMAC signature; the key is `~/.claude/security/.key` (readable only by you). If the file is edited outside the gate, every check freezes with a "signature mismatch" warning until you delete `state.json` yourself. Replacing key and file together only wipes open approvals — it can't grant any.
- **State files.** Edit / Write / MultiEdit / NotebookEdit into `~/.claude/security/` are blocked, and so is any shell command that mentions that folder or `state.json`.
- **Confirmations** are counted only when the whole message is `Accept risk N` / `Принимаю риск N`.

## After-the-fact alarm

A `PostToolUse` hook (`security-watch.py`) runs after every shell command and compares the usual install and autostart locations with the previous run: LaunchAgents/LaunchDaemons, systemd user units, `~/.config/autostart`, crontab, Homebrew Cellar/Caskroom, global `node_modules`, pipx/uv tools, `~/.local/bin`, `~/.cargo/bin`, `~/go/bin`, `~/.bun/bin`, Python user site-packages and `~/.claude/plugins`. Anything new is written to the journal and reported to Claude, which is told to warn you. This catches installs that slipped past the text-based gate.

## Want a real wall? Turn on the Claude Code sandbox

Claude Code has a built-in sandbox for shell commands ([docs](https://code.claude.com/docs/en/sandboxing.md)): writes only to the project and temp folders, network only to allowed domains. Combined with this gate it closes most bypasses. Read the docs before enabling it: deny reading `~/.ssh` and similar explicitly, turn off the unsandboxed-retry escape (`allowUnsandboxedCommands: false`), and keep the domain allowlist narrow. MCP servers and plugins run outside the sandbox, which is why this gate still checks them.

## Limits — read before relying on it

This is a speed bump, not a sandbox.

- Detection is pattern matching on the command text. A command assembled from variables, an alias, or code downloaded and run by an already-installed tool will slip through.
- The signing key sits in the same folder, so a model that gets shell access past the text filters could still re-sign the file. The signature stops simple edits, not a determined attacker.
- **Confirmations are not proof that a human typed them.** Claude Code runs `UserPromptSubmit` hooks not only on your messages but also on background-agent reports and messages from other sessions ([docs](https://code.claude.com/docs/en/hooks.md)). Requiring the whole message to be the confirmation makes accidental approval unlikely, but a message consisting of exactly `Accept risk N` from such a source would still count.
- The `security-master` agent itself is a model: it can be fooled by a well-disguised package.
- **Privacy of the journal.** `~/.claude/security/risk-log.md` and `state.json` store the full text of every stopped command (including any tokens typed into it) and the folder it was run from. Keep them private; never commit or share them.
- **Cost.** The agent runs on the `opus` model by default, and every stopped command costs one agent run from your Claude usage. Change `model:` in `agents/security-master.md` to make it cheaper.
- The agent answers in the language you write in.

## Uninstall

```bash
python3 install.py --uninstall          # removes our 2 hooks and 5 files; asks before deleting your risk journal
python3 install.py --uninstall --purge  # also deletes ~/.claude/security without asking
```

Every install/uninstall saves a copy of your settings as `~/.claude/settings.json.bak-<date>`; to roll back by hand, copy one back over `settings.json`. Add `--dry-run` to any command to see what it would change.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. Security issues: see [SECURITY.md](SECURITY.md).
