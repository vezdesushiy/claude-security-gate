#!/usr/bin/env python3
"""PreToolUse gate: installs / third-party code must pass security-master review.

Flow per command (keyed by sha of exact command text):
  new        -> deny, create check #N, ask Claude to run security-master agent
  reviewed   -> green: allow; yellow: needs 1 owner confirm; red: needs 2
Owner confirms are recorded only by security-confirm.py (UserPromptSubmit),
so the model cannot fake them. State file edits by the model are blocked here.
"""
import json, os, re, sys
sys.path.insert(0, __import__("os").path.expanduser("~/.claude/security"))
import seclib as s


RISKY = [
    r"\b(pip[\d.]*|uv\s+pip|pipx|uv\s+tool)\s+install\s+(?!-r\b|-e\s+\.|\.\s*$)\S",
    r"\buvx\s+\S",
    r"\bbunx\s+\S",
    r"\bnpm\s+exec\b",
    r"\b(pnpm|yarn)\s+dlx\b",
    r"\bdeno\s+(run|install)\b[^;&|]*\bhttps?:",
    r"\bdocker\s+(run|pull)\b",
    r"\bpodman\s+(run|pull)\b",
    r"\bgit\s+submodule\s+add\b",
    # process substitution: bash <(curl ...), source <(wget ...)
    r"\b((ba|z)?sh|source|python3?)\s+<\(\s*(curl|wget)\b",
    r"(^|[;&|\s])\.\s+<\(\s*(curl|wget)\b",
    r"\b(npm|pnpm|yarn|bun)\s+(i|install|add)\s+(-g\s+|--global\s+)?[^-\s]",
    r"\bnpx\s+(-y\s+)?\S",
    r"\bbrew\s+install\b",
    r"\bbrew\s+tap\s+[^-\s]",  # bare `brew tap` only lists taps
    r"\b(gem|cargo|go)\s+install\b",
    r"\bgit\s+clone\b",
    r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b",
    r"\b(curl|wget)\b[^|]*\|\s*python",
    r"\bclaude\s+(mcp\s+add|plugin\s+(install|add))\b",
    r"\blaunchctl\s+(load|bootstrap)\b",
    # writing into autostart dirs (reading plists is fine)
    r"\b(cp|mv|ln|tee|ditto|rsync)\b[^;&|]*Launch(Agents|Daemons)/",
    r">\s*\S*Launch(Agents|Daemons)/",
]

SHELL_EXEC = re.compile(r"\b(ba|z)?sh\s+-c\b|\beval\b|\b(ba|z)?sh\s*<<")


def code_only(cmd):
    """Drop text that is data, not commands: heredoc bodies and quoted strings.
    Kept as-is when the text itself is fed to a shell (sh -c, eval, sh <<EOF)."""
    if SHELL_EXEC.search(cmd):
        return cmd
    cmd = re.sub(r"<<-?\s*['\"]?(\w+)['\"]?([^\n]*)\n.*?\n\s*\1\s*(\n|$)",
                 r"\2\n", cmd, flags=re.S)
    cmd = re.sub(r"'[^']*'", "''", cmd)
    cmd = re.sub(r'"(?:\\.|[^"\\])*"', '""', cmd)
    return cmd


def deny(msg):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": msg}}, ensure_ascii=False))
    sys.exit(0)


HOME = os.path.expanduser("~")
SEC_DIR = os.path.realpath(os.path.join(HOME, ".claude", "security"))
# The only command allowed to touch the security dir: an exact verdict call.
VERDICT_RE = re.compile(
    r"^python3 -I (~|" + re.escape(HOME) + r")/\.claude/security/verdict\.py "
    r"\d+ (green|yellow|red) .+$")
FORBIDDEN_IN_VERDICT = re.compile(r"[;&|`<>\n\r]|\$\(")
# Anything mentioning the security dir / state file is treated as tampering.
# `cd security` / `cd ~/.claude && cd security`, but not a folder like `claude-security-gate`.
TAMPER_RE = re.compile(r"\.claude/security|state\.json|\.key\b|\bcd\b[^;&|]*(^|[\s/])security(/|\s|$|[;&|])")
VERDICT_AGENT = "security-master"
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}


def is_verdict_call(cmd):
    c = cmd.strip()
    return bool(VERDICT_RE.match(c)) and not FORBIDDEN_IN_VERDICT.search(c)


def in_sec_dir(path):
    if not path:
        return False
    p = os.path.realpath(os.path.expanduser(path))
    return p == SEC_DIR or p.startswith(SEC_DIR + os.sep)


def main():
    data = json.load(sys.stdin)
    tool = data.get("tool_name", "")
    ti = data.get("tool_input", {}) or {}
    tamper = "🛡 SECURITY GATE: ~/.claude/security is changed only by the gate hooks and verdict.py."

    if tool != "Bash":
        if tool not in WRITE_TOOLS:
            return  # Read/Grep of the risk log is fine
        for key in ("file_path", "notebook_path", "path"):
            if in_sec_dir(ti.get(key, "")):
                deny(tamper)
        return
    cmd = ti.get("command", "")
    if is_verdict_call(cmd):
        # agent_type is set by Claude Code itself (not by tool_input) when a subagent
        # runs the tool, so the main chat cannot hand out its own verdicts.
        if data.get("agent_type") != VERDICT_AGENT:
            deny("🛡 SECURITY GATE: only the security-master agent can record a verdict.")
        return
    if TAMPER_RE.search(cmd):
        deny(tamper)
    code = code_only(cmd)
    if not any(re.search(p, code) for p in RISKY):
        return

    try:
        st = s.load()
    except s.TamperError as e:
        deny(f"🛡 SECURITY GATE: {e}")
    h = s.cmd_hash(cmd)
    chk = next((c for c in st["checks"].values() if c["hash"] == h and not c.get("used")), None)
    if chk is None:
        n = s.new_check(st, cmd, data.get("cwd", ""))
        s.save(st)
        deny(f"🛡 SECURITY GATE — check #{n}. This command installs or runs third-party code.\n"
             f"Launch the security-master agent with this exact command and number {n}; "
             f"it records a verdict via ~/.claude/security/verdict.py. Then show the user the "
             f"verdict and risks, and repeat the command verbatim after they confirm.")
    if not chk.get("level"):
        deny(f"🛡 Check #{chk['n']} has no verdict from security-master yet.")
    need = s.NEED[chk["level"]]
    got = len(chk.get("confirms", []))
    if got < need:
        deny(f"🛡 Check #{chk['n']}: risk {chk['level'].upper()}. "
             f"User confirmations needed: {need}, have {got}. Show the user the verdict and risks; "
             f"they confirm by sending a message that says only \"Accept risk {chk['n']}\" "
             f"(or \"Принимаю риск {chk['n']}\")"
             + (", as two separate messages." if need == 2 else "."))
    chk["used"] = s.now()
    s.save(st)
    s.log(f"#{chk['n']} RUN ({chk['level']}, confirmations {got}): `{cmd}`")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # fail closed for risky, but never block on our own bug silently
        deny(f"🛡 SECURITY GATE crashed ({e}). Tell the user; the command was blocked.")
