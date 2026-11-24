#!/usr/bin/env python3
"""PreToolUse gate: installs / third-party code must pass security-master review.

Flow per command (keyed by sha of exact command text):
  new        -> deny, create check #N, ask Claude to run security-master agent
  reviewed   -> green: allow; yellow: needs 1 owner confirm; red: needs 2
Owner confirms are recorded only by security-confirm.py (UserPromptSubmit),
so the model cannot fake them. State file edits by the model are blocked here.
"""
import json, re, sys
sys.path.insert(0, __import__("os").path.expanduser("~/.claude/security"))
import seclib as s

NEED = {"green": 0, "yellow": 1, "red": 2}

RISKY = [
    r"\b(pip3?|uv\s+pip|pipx|uv\s+tool)\s+install\s+(?!-r\b|-e\s+\.|\.\s*$)\S",
    r"\buvx\s+\S",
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


def main():
    data = json.load(sys.stdin)
    tool = data.get("tool_name", "")
    ti = data.get("tool_input", {}) or {}

    # Protect state from the model itself
    target = ti.get("command", "") + " " + ti.get("file_path", "")
    if "security/state.json" in target and "verdict.py" not in target:
        deny("SECURITY GATE: журнал подтверждений меняет только пользователь своими сообщениями.")
    if tool != "Bash":
        return
    cmd = ti.get("command", "")
    if "security/verdict.py" in cmd:
        return
    code = code_only(cmd)
    if not any(re.search(p, code) for p in RISKY):
        return

    st = s.load()
    h = s.cmd_hash(cmd)
    chk = next((c for c in st["checks"].values() if c["hash"] == h and not c.get("used")), None)
    if chk is None:
        n = s.new_check(st, cmd, data.get("cwd", ""))
        s.save(st)
        deny(f"🛡 SECURITY GATE — проверка №{n}. Команда ставит/запускает чужой код.\n"
             f"Запусти агента security-master с этой командой и номером {n}; "
             f"он вынесет вердикт через ~/.claude/security/verdict.py. Потом повтори команду дословно.")
    if not chk.get("level"):
        deny(f"🛡 Проверка №{chk['n']} ещё без вердикта security-master.")
    need = NEED[chk["level"]]
    got = len(chk.get("confirms", []))
    if got < need:
        deny(f"🛡 Проверка №{chk['n']}: риск {chk['level'].upper()}. "
             f"Нужно подтверждений пользователя: {need}, есть {got}. "
             f"Покажи пользователю риски; он пишет отдельным сообщением «Принимаю риск {chk['n']}».")
    chk["used"] = s.now()
    s.save(st)
    s.log(f"№{chk['n']} ВЫПОЛНЕНО ({chk['level']}, подтверждений {got}): `{cmd}`")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # fail closed for risky, but never block on our own bug silently
        deny(f"🛡 SECURITY GATE сломался ({e}). Сообщи пользователю.")
