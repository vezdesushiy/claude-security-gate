# claude-security-gate

A security gate for [Claude Code](https://claude.com/claude-code): before Claude installs or runs third-party code on your machine, a dedicated `security-master` agent reviews it and gives a green / yellow / red verdict. Even a green verdict waits for one message from you. It is a speed bump against accidental and careless installs, not a sandbox — read [Limits](#limits--read-before-relying-on-it) before relying on it.

## What it catches

- Package installs: `pip` / `pip3.x` / `python -m pip` / `uv pip` / `uv add` / `pipx` / `uv tool install` / `poetry add` / `conda install`, `npm` / `pnpm` / `yarn` / `bun add|install <package>`, `gem` / `cargo` / `go install`, `brew install|upgrade|reinstall|bundle` / `brew tap`, `mas` / `port` / `apt-get install`, VS Code and `gh` extensions
- Run-without-install: `npx`, `uvx`, `bunx`, `pipx run`, `uv run --with`, `go run pkg@version`, `npm exec`, `npm create`, `pnpm dlx`, `yarn dlx`, `deno run <url>`
- Remote scripts: `curl … | sh` (also through `sudo`, `tee`, a full path, `python`, `node`), `bash <(curl …)`, `sh -c "$(curl …)"`, anything piped into a bare shell (`base64 -d | sh`), download-then-run (`curl -o f … && sh f`)
- Foreign code in other forms: `git clone`, `git submodule add`, `docker run|pull`, `podman run|pull`, `claude mcp add`, `claude plugin install`, `claude plugin marketplace add`
- Autostart and startup files: `launchctl load|bootstrap|submit`, `crontab <file>`, writes into `LaunchAgents` / `LaunchDaemons`, `~/.zshrc` and friends, `.mcp.json`, `~/.claude.json`, `~/.ssh/authorized_keys` — from the shell **and** from the Write / Edit tools
- Cheap disguises: quotes inside a word (`p'i'p`), `"pip" install`, `$VAR install …`, `${IFS}`, `bash -lc '…'`, `python -c "…pip install…"`, `xargs pip install`
- The same rules for shell-like and path-like arguments of MCP tools (`mcp__*`)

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
- **State files.** Edit / Write / MultiEdit / NotebookEdit into `~/.claude/security/` are blocked, and so is any shell command that mentions that folder (also through a wildcard such as `sec*` or a half-built path) or `state.json`.
- **The gate's own files.** The three hook scripts, the `security-master` instructions (including a project-level file with the same name) and the gate's entries in `~/.claude/settings.json` cannot be changed by the model's file tools or by shell commands that name them. Other edits of `settings.json` still work; `disableAllHooks` is refused. You change these files yourself, by hand or with `install.py`.
- **A verdict is tied to a text, and everyone is shown that text.** The reviewer reads the command from the journal, not from the request; `verdict.py` and the confirmation both print the exact command they apply to. Two tool calls at the same moment can no longer end up under one number.
- **If the gate is broken, installs stay blocked.** A missing or damaged `seclib.py` stops risky commands instead of letting them through; ordinary commands keep working so you can repair it.
- **Confirmations** are counted only when the whole message is `Accept risk N` / `Принимаю риск N`.

## After-the-fact alarm

A `PostToolUse` hook (`security-watch.py`) runs after every shell command and compares the usual install and autostart locations with the previous run: LaunchAgents/LaunchDaemons, systemd user units, `~/.config/autostart`, crontab, Homebrew (Cellar, Caskroom, `bin`), `/usr/local/bin`, `/Applications`, global `node_modules` (also under nvm), pipx/uv tools, `~/bin`, `~/.local/bin`, `~/.cargo/bin`, `~/go/bin`, `~/.bun/bin`, Python site-packages (user, Homebrew, python.org, pyenv), VS Code extensions, the npx cache, shell startup files, `~/.ssh/authorized_keys`, MCP servers registered in `~/.claude.json`, and `~/.claude/plugins|skills|agents|hooks`. New items, and programs whose file was replaced, are written to the journal and reported to Claude, which is told to warn you. The snapshot is signed; if it disappears or is edited, that itself is reported.

It does not look inside project folders (`node_modules`, `.venv`) or deeper than the top level of a watched folder.

## Want a real wall? Turn on the Claude Code sandbox

Claude Code has a built-in sandbox for shell commands ([docs](https://code.claude.com/docs/en/sandboxing.md)): writes only to the project and temp folders, network only to allowed domains. Combined with this gate it closes most bypasses. Read the docs before enabling it: deny reading `~/.ssh` and similar explicitly, turn off the unsandboxed-retry escape (`allowUnsandboxedCommands: false`), and keep the domain allowlist narrow. MCP servers and plugins run outside the sandbox, which is why this gate still checks them.

## Limits — read before relying on it

This is a speed bump, not a sandbox.

- Detection is pattern matching on the command text. It stops the plain and the lightly disguised forms listed above. A command assembled piece by piece (`pip ${X}install`), a script written to disk and then run (`sh ./install.sh`), code that downloads and executes from inside Python or Node, or a tool that is already installed and fetches more code will slip through.
- **Installing what the project already declares is not stopped:** `pip install -r requirements.txt`, `pip install -e .`, `pip install .`, bare `npm install` / `npm ci` / `yarn`, `poetry install`, `uv sync`, `bundle install`, `make install`, `docker build` / `docker compose up`. Their package lists are ordinary project files, and the model can edit those files. Review changes to them yourself.
- **The gate cannot protect itself from a determined model.** Its files, the signing key and the journal belong to your user account, the same account Claude's shell runs under. The text filters block the direct and the wildcard routes; a script that builds the path at run time can still read the key, re-sign the journal, or switch the hooks off. The signature stops simple edits, not a determined attacker. For a real barrier use the sandbox (above) and deny it access to the gate's folder, `~/.claude/hooks` and `~/.claude/settings.json`.
- **Confirmations are not proof that a human typed them.** Claude Code runs `UserPromptSubmit` hooks not only on your messages but also on background-agent reports and messages from other sessions ([docs](https://code.claude.com/docs/en/hooks.md)). Requiring the whole message to be the confirmation makes accidental approval unlikely, but a message consisting of exactly `Accept risk N` from such a source would still count.
- The `security-master` agent itself is a model: it can be fooled by a well-disguised package.
- **Privacy of the journal.** `~/.claude/security/risk-log.md` and `state.json` store the full text of every stopped command (including any tokens typed into it) and the folder it was run from. Keep them private; never commit or share them.
- **Cost.** The agent runs on the `opus` model by default, and every stopped command costs one agent run from your Claude usage. Change `model:` in `agents/security-master.md` to make it cheaper.
- The agent answers in the language you write in.

## Uninstall

```bash
python3 install.py --uninstall          # removes our 3 hooks and 6 files; asks before deleting your risk journal
python3 install.py --uninstall --purge  # also deletes ~/.claude/security without asking
```

Every install/uninstall that changes your settings saves a copy as `~/.claude/settings.json.bak-<date>`; to roll back by hand, copy one back over `settings.json`. Installing over an older version updates the hook entries and keeps a `.bak-<date>` copy of every gate file that differed. Hooks of other tools are never touched. Add `--dry-run` to any command to see what it would change.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. Security issues: see [SECURITY.md](SECURITY.md).

## Who made this

I am not a programmer. I run a business and build my own working processes with AI, and I made this gate for my own daily use. The ideas, the requirements and the decisions are mine; the code, the tests and the security review were written by Claude models under my direction (Claude Fable 5.2 at the time of this release). I use it every day — but treat it accordingly: read the code before you install it, and expect rough edges.
