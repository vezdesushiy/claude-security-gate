#!/usr/bin/env python3
"""PreToolUse gate: installs / third-party code must pass security-master review.

Flow per action (keyed by sha of the exact command text):
  new        -> deny, create check #N, ask Claude to run security-master agent
  reviewed   -> green/yellow: needs 1 owner confirm; red: needs 2
Owner confirms are recorded only by security-confirm.py (UserPromptSubmit).
The gate also refuses changes to its own files: the state folder, the three hook
scripts, the reviewer's instructions and its wiring in settings.json.

This is a text filter. It raises the bar; it is not a sandbox (see README, Limits).
"""
import fnmatch, hashlib, json, os, re, sys
sys.path.insert(0, os.path.expanduser("~/.claude/security"))
try:
    import seclib as s
    IMPORT_ERROR = None
except Exception as e:  # broken/missing seclib must not turn the gate off
    s, IMPORT_ERROR = None, e

MAX_CMD = 50000  # longer commands are refused unread (also keeps the regexes fast)

SH = r"(?:ba|z|da|k|fi|c)?sh"
INTERP = r"(?:python[\d.]*|node|perl|ruby|php|osascript|deno|bun)"
SUDO = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:\S*/)?"
# `pip install` of what the project itself declares is let through (documented):
PROJECT_FILE = r"(?:-r\s+(?!/dev/)[\w.][\w./-]*|-e\s+\.|\.)\s*(?:$|[;&|\n)])"
PKG = r"(?:pip[\d.]*|pipx|uv|npm|pnpm|yarn|bun|brew|gem|cargo|go|conda|mamba|poetry)"

RISKY = [
    # --- Python
    r"\b(pip[\d.]*|uv\s+pip|pipx|uv\s+tool)\s+install\s+(?!" + PROJECT_FILE + r")\S",
    r"\bpip\.main\b|\beasy_install\b",
    r"\buv\s+(add|tool\s+run)\b",
    r"\buv\s+run\b[^;&|\n]*\s--with\b",
    r"\buvx\s+\S",
    r"\bpipx\s+(run|inject)\b",
    r"\b(poetry|pdm)\s+add\b",
    r"\b(conda|mamba|micromamba)\s+(install|create)\b",
    # --- JavaScript
    r"\b(npm|pnpm|yarn|bun)\s+(i|install|add)\s+(-g\s+|--global\s+)?[^-\s]",
    r"\b(npm|pnpm|yarn|bun)\s+(create|init)\s+[^-\s]",
    r"\bnpx\s+(-y\s+)?\S",
    r"\bbunx\s+\S|\bbun\s+x\s+\S",
    r"\bnpm\s+exec\b",
    r"\b(pnpm|yarn)\s+dlx\b",
    r"\bdeno\s+(run|install)\b[^;&|\n]{0,400}\bhttps?:",
    # --- other package managers
    r"\bbrew\s+(install|reinstall|upgrade|bundle)\b",
    r"\bbrew\s+tap\s+[^-\s]",  # bare `brew tap` only lists taps
    r"\b(gem|cargo)\s+install\b|\bcargo\s+add\b",
    r"\bgo\s+(install|get)\b|\bgo\s+run\s+\S+@",
    r"\b(mas|port|apt|apt-get|dnf|yum|snap|flatpak)\s+(-\S+\s+)*install\b",
    r"\bcomposer\s+(global\s+)?require\b",
    r"\bnix\s+run\b|\bnix-env\s+-i",
    r"\binstaller\s+-pkg\b",
    r"\bcode\s+--install-extension\b",
    r"\bgh\s+(extension\s+install|repo\s+clone)\b",
    # --- containers, repositories
    r"\b(docker|podman)\s+(run|pull)\b",
    r"\bgit\s+(-\S+\s+\S+\s+)*(clone|submodule\s+add)\b",
    # --- remote code straight into an interpreter
    r"\b(" + SH + r"|source|" + INTERP + r")\s+<\(\s*(curl|wget)\b",
    r"(^|[;&|\s])\.\s+<\(\s*(curl|wget)\b",
    r"\b(curl|wget)\b[^;&\n]{0,2000}\|\s*" + SUDO + r"(" + SH + r"|" + INTERP + r")\b",
    r"\b(" + SH + r"|eval|source|" + INTERP + r")\b[^;&|\n]{0,400}\$\(\s*(curl|wget)\b",
    # anything piped into a bare shell (base64 -d | sh, printf … | sh, cat <<EOF | sh)
    r"\|\s*" + SUDO + SH + r"\s*(-s\b[^;&|\n]*)?($|[;&|\n)])",
    # download to a file, then run it
    r"(\bcurl\b[^;&\n]{0,2000}(\s-[a-zA-Z]*[oO]\b|>|\|\s*tar\b)|\bwget\b)[\s\S]{0,2000}?(&&|;|\n)"
    r"[\s\S]{0,2000}?(\b" + SH + r"\s+[^-\s]|\bchmod\s+\S*\+x|(^|[\s;&|])\./\S)",
    # package manager reached through a variable or xargs
    r"(^|[;&|(\n]\s*)\$\{?\w+\}?\s+(install|add|i)\s+\S",
    r"\bxargs\b[^;&|\n]{0,400}\b(" + PKG + r"|" + SH + r")\b",
    # --- Claude Code extensions
    r"\bclaude\s+(mcp\s+add|plugin\s+(install|add|marketplace\s+add))",
    # --- autostart
    r"\blaunchctl\s+(load|bootstrap|submit|enable|kickstart)\b",
    r"\b(cp|mv|ln|tee|ditto|rsync|install)\b[^;&|\n]{0,400}Launch(Agents|Daemons|[*?\[])",
    r">\s*\S*Launch(Agents|Daemons)/",
    r"\bcd\b[^;&|\n]{0,400}Launch(Agents|Daemons)",
    r"\bcrontab\s+(?!-l\b)\S",
    r"(>>?|\btee\b(\s+-a)?)\s*\S*/\.(zshrc|zprofile|zshenv|zlogin|bashrc|bash_profile|profile)\b",
]

# The text itself is handed to an interpreter: quoted strings are code, not data.
EXEC_RE = re.compile(
    r"\b" + SH + r"\b[^;&|\n]{0,200}\s-[a-zA-Z]*c\b"          # sh -c, bash -lc, sh -ec
    r"|\beval\b|\balias\s+\w+="
    r"|\b(" + SH + r"|" + INTERP + r")\s*(-\s*)?<<"            # sh <<EOF, python3 - <<EOF, sh <<<
    r"|\|\s*" + SUDO + r"(" + SH + r"|" + INTERP + r")\b"      # … | sh, … | python
    r"|\b" + INTERP + r"\b[^;&|\n]{0,200}\s-{1,2}(c|e|eval|p)\b"  # python -c, node -e
    r"|\bxargs\b")


def dequote(cmd):
    """Undo cheap shell disguises: p'i'p, "pip", \\pip, pip${IFS}install, line continuations."""
    cmd = cmd.replace("\\\n", "")
    cmd = re.sub(r"\$\{?IFS\}?", " ", cmd)
    cmd = re.sub(r"'([^'\s]*)'", r"\1", cmd)
    cmd = re.sub(r'"([^"\s\\$`]*)"', r"\1", cmd)
    return re.sub(r"\\([\w./-])", r"\1", cmd)


def strip_quoted(cmd):
    cmd = re.sub(r"'[^']*'", "''", cmd)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', cmd)


def strip_data(cmd):
    """Drop text that is data, not commands: heredoc bodies and quoted strings."""
    cmd = re.sub(r"<<-?\s*(\w+)([^\n]*)\n.*?\n\s*\1\s*(\n|$)", r"\2\n", cmd, flags=re.S)
    return strip_quoted(cmd)


def views(cmd):
    """The texts the RISKY patterns are matched against."""
    d = dequote(cmd)
    # `echo "curl x | sh"` is data; `sh -c "…"` / `… | sh` (outside quotes) make it code
    if not EXEC_RE.search(strip_quoted(d)):
        return [strip_data(d)]
    # ['pip','install','x'] -> pip install x
    flat = dequote(re.sub(r"""['"]\s*,\s*['"]""", " ", cmd)).replace("'", " ").replace('"', " ")
    return [d, flat]


def is_risky(cmd):
    return any(re.search(p, v) for v in views(cmd) for p in RISKY)


def deny(msg):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": msg}}, ensure_ascii=False))
    sys.exit(0)


HOME = os.path.expanduser("~")
CLAUDE = os.path.realpath(os.path.join(HOME, ".claude"))
SEC_DIR = os.path.join(CLAUDE, "security")
OUR_HOOKS = ("security-gate.py", "security-confirm.py", "security-watch.py")
GATE_FILES = {os.path.join(CLAUDE, "hooks", h) for h in OUR_HOOKS}
AGENT_REL = os.path.join(".claude", "agents", "security-master.md")
USER_SETTINGS = os.path.join(CLAUDE, "settings.json")
SETTINGS_NAMES = ("settings.json", "settings.local.json")
RC_FILES = (".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile")

# The only command allowed to touch the security dir: an exact verdict call.
VERDICT_RE = re.compile(
    r"^python3 -I (~|" + re.escape(HOME) + r")/\.claude/security/verdict\.py "
    r"\d+ (green|yellow|red) .+$")
FORBIDDEN_IN_VERDICT = re.compile(r"[;&|`<>\n\r]|\$\(")
VERDICT_AGENT = "security-master"
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}

TAMPER = "🛡 SECURITY GATE: ~/.claude/security is changed only by the gate hooks and verdict.py."
OWNER_ONLY = ("🛡 SECURITY GATE: the gate's own files (its hook scripts, the security-master "
              "instructions, its wiring in settings.json) are changed only by the user, by hand "
              "or with install.py. Tell the user what you wanted to change and why.")

# `cd security` / `cd ~/.claude && cd security`, but not a folder like `claude-security-gate`.
STATE_RE = re.compile(r"state\.json|\.key\b")
CD_RE = re.compile(r"\bcd\s+([^\s;&|]+)")
DOT_CLAUDE_RE = re.compile(r"\.claude/+([^\s/;&|)'\"]*)(?:/+([^\s/;&|)'\"]*))?")
WRITE_HINT = re.compile(
    r"\b(rm|mv|cp|chmod|chown|chflags|sed|tee|truncate|ln|install|dd|unlink|rsync|ditto|patch)\b"
    r"|(?<![0-9&>])>>?\s*(?!/dev/null|&|>)\S"
    r"|\bopen\([^)]*,\s*['\"]?[wax+]"
    r"|\.(write|write_text|dump|unlink|remove|rename|replace|chmod|rmtree|move|copy\w*)\s*\("
    r"|\bwriteFile|\brmSync|\bunlinkSync")


def hits(comp, name, prefix=False):
    """Could the path component `comp` (maybe a glob / half-built string) mean `name`?"""
    lead = re.match(r"[\w.-]*", comp).group(0)
    if lead == name:
        return True
    if prefix and len(lead) >= 2 and name.startswith(lead):
        return True  # 'secu'+'rity', ${D}ity …
    if any(ch in comp for ch in "$`{"):
        return True
    if any(ch in comp for ch in "*?["):
        try:
            return fnmatch.fnmatchcase(name, comp)
        except Exception:
            return True
    return False


def bash_tamper(cmd):
    """Reason to refuse a shell command that reaches for the gate's own files, or None."""
    d = dequote(cmd)
    if STATE_RE.search(d):
        return TAMPER
    for m in CD_RE.finditer(d):
        if any(hits(c, "security") for c in m.group(1).split("/") if c):
            return TAMPER
    writes = bool(WRITE_HINT.search(d))
    for m in DOT_CLAUDE_RE.finditer(d):
        first, second = m.group(1), m.group(2)
        if hits(first, "security", prefix=True):
            return TAMPER
        if not writes:
            continue
        if hits(first, "hooks") and (second is None or any(hits(second, h) for h in OUR_HOOKS)):
            return OWNER_ONLY
        if any(hits(first, n) for n in SETTINGS_NAMES):
            return OWNER_ONLY
        if hits(first, "agents") and (second is None or hits(second, "security-master.md")):
            return OWNER_ONLY
    if writes and ".claude" in d:
        if re.search(r"security-(gate|confirm|watch|master|\*|\?)", d):
            return OWNER_ONLY
        if re.search(r"\b(rm|mv)\b[^;&|\n]*\.claude/?(\s|$)", d):
            return OWNER_ONLY
    return None


def is_verdict_call(cmd):
    c = cmd.strip()
    return bool(VERDICT_RE.match(c)) and not FORBIDDEN_IN_VERDICT.search(c)


def real(path):
    return os.path.realpath(os.path.expanduser(path))


def in_sec_dir(p):
    return p == SEC_DIR or p.startswith(SEC_DIR + os.sep)


def our_wiring(cfg):
    """Our hook entries in a settings object: {(event, matcher, command)}."""
    out = set()
    hooks = cfg.get("hooks") if isinstance(cfg, dict) else None
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        for g in groups if isinstance(groups, list) else []:
            for h in (g.get("hooks") or []) if isinstance(g, dict) else []:
                cmd = h.get("command", "") if isinstance(h, dict) else ""
                if any(name in cmd for name in OUR_HOOKS):
                    out.add((event, g.get("matcher"), cmd))
    return out


def settings_after(tool, ti, p):
    """Text of a settings file after this Write/Edit/MultiEdit, or None if it can't be told."""
    if tool == "Write":
        return ti.get("content")
    try:
        with open(p) as f:
            text = f.read()
    except OSError:
        text = ""
    edits = ti.get("edits") if tool == "MultiEdit" else [ti]
    if tool not in ("Edit", "MultiEdit") or not isinstance(edits, list) or not edits:
        return None
    for e in edits:
        old, new = e.get("old_string"), e.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str) or (old and old not in text):
            return None
        text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
    return text


def check_settings(tool, ti, p):
    text = settings_after(tool, ti, p)
    try:
        new = json.loads(text)
    except (TypeError, ValueError):
        deny(OWNER_ONLY + " (The gate could not tell what settings.json would look like after "
                          "this change.)")
    if isinstance(new, dict) and new.get("disableAllHooks"):
        deny(OWNER_ONLY + " (disableAllHooks would switch the gate off.)")
    if p != USER_SETTINGS:
        return
    try:
        with open(p) as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    if not our_wiring(old) <= our_wiring(new):
        deny(OWNER_ONLY + " (This change removes or alters the gate's hook entries.)")


def review_target(p):
    """Paths where a plain file write is itself an install: autostart, shell startup, MCP config."""
    if re.search(r"/Library/Launch(Agents|Daemons)/", p + "/"):
        return "autostart item"
    if any(p.startswith(real(os.path.join(HOME, d)) + os.sep)
           for d in (".config/autostart", ".config/systemd/user")):
        return "autostart item"
    if os.path.dirname(p) == real(HOME) and os.path.basename(p) in RC_FILES:
        return "shell startup file"
    if os.path.basename(p) == ".mcp.json" or p == real(os.path.join(HOME, ".claude.json")):
        return "MCP server configuration"
    if p == real(os.path.join(HOME, ".ssh", "authorized_keys")):
        return "SSH access list"
    return None


def review(cmd, cwd, what="This command installs or runs third-party code."):
    """Open a check for a new action, or let a reviewed and confirmed one through."""
    if s is None:
        deny(f"🛡 SECURITY GATE is broken ({IMPORT_ERROR}); installs are blocked until the user "
             f"repairs it (python3 install.py). Tell the user.")
    with s.locked():
        try:
            st = s.load()
        except s.TamperError as e:
            deny(f"🛡 SECURITY GATE: {e}")
        h = s.cmd_hash(cmd)
        chk = next((c for c in st["checks"].values() if c["hash"] == h and not c.get("used")), None)
        if chk is None:
            n = s.new_check(st, cmd, cwd)
            s.save(st)
            deny(f"🛡 SECURITY GATE — check #{n}. {what}\n"
                 f"Launch the security-master agent with number {n}; it reads the exact text "
                 f"under review from the journal and records a verdict via "
                 f"~/.claude/security/verdict.py. Then show the user the exact action, the verdict "
                 f"and the risks, and repeat the action verbatim after they confirm.")
        if not chk.get("level"):
            deny(f"🛡 Check #{chk['n']} has no verdict from security-master yet.")
        need = s.NEED[chk["level"]]
        got = len(chk.get("confirms", []))
        if got < need:
            deny(f"🛡 Check #{chk['n']}: risk {chk['level'].upper()}. "
                 f"User confirmations needed: {need}, have {got}. Show the user this exact action "
                 f"— {cmd[:500]} — with the verdict and risks; "
                 f"they confirm by sending a message that says only \"Accept risk {chk['n']}\" "
                 f"(or \"Принимаю риск {chk['n']}\")"
                 + (", as two separate messages." if need == 2 else "."))
        chk["used"] = s.now()
        s.save(st)
        s.log(f"#{chk['n']} RUN ({chk['level']}, confirmations {got}): `{cmd}`")


def check_bash(cmd, data):
    if not isinstance(cmd, str):
        raise ValueError("command is not text")
    if len(cmd) > MAX_CMD:
        deny(f"🛡 SECURITY GATE: the command is {len(cmd)} characters long — too long to inspect. "
             f"Put the data in a file and run a short command.")
    if is_verdict_call(cmd):
        # agent_type is set by Claude Code itself (not by tool_input) when a subagent
        # runs the tool, so the main chat cannot hand out its own verdicts.
        if data.get("agent_type") != VERDICT_AGENT:
            deny("🛡 SECURITY GATE: only the security-master agent can record a verdict.")
        return
    reason = bash_tamper(cmd)
    if reason:
        deny(reason)
    if is_risky(cmd):
        review(cmd, data.get("cwd", ""))


def check_path(tool, ti, path, data):
    p = real(path)
    if in_sec_dir(p):
        deny(TAMPER)
    if p in GATE_FILES or p.endswith(os.sep + AGENT_REL):
        deny(OWNER_ONLY)
    if os.path.basename(p) in SETTINGS_NAMES and os.path.basename(os.path.dirname(p)) == ".claude":
        check_settings(tool, ti, p)
        return
    kind = review_target(p)
    if kind:
        digest = hashlib.sha256(json.dumps(ti, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
        review(f"{tool} {p} [content {digest}]", data.get("cwd", ""),
               f"This writes a {kind}: {p}. Review the full content being written.")


def main():
    data = json.load(sys.stdin)
    tool = data.get("tool_name", "")
    ti = data.get("tool_input", {}) or {}
    if tool == "Bash":
        return check_bash(ti.get("command", ""), data)
    if tool in WRITE_TOOLS:
        for key in ("file_path", "notebook_path", "path"):
            if ti.get(key):
                check_path(tool, ti, ti[key], data)
        return
    if isinstance(tool, str) and tool.startswith("mcp__"):
        # third-party tools: shell-like arguments get the Bash rules, path-like ones the path rules
        for key, val in ti.items():
            if not isinstance(val, str) or not val:
                continue
            if key.lower() in ("command", "cmd", "script", "code", "shell"):
                check_bash(val, data)
            elif val[0] in "/~" and len(val) < 4096:
                check_path("Write", {"content": None, "via": tool, "args": ti}, val, data)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # fail closed, but never block on our own bug silently
        deny(f"🛡 SECURITY GATE crashed ({e}). Tell the user; the command was blocked.")
