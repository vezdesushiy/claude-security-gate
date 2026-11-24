#!/usr/bin/env python3
"""Install security-gate into ~/.claude: copy files, register hooks in settings.json (backup first)."""
import json, os, shlex, shutil, sys, time

SRC = os.path.dirname(os.path.abspath(__file__))
CLAUDE = os.path.expanduser("~/.claude")
SETTINGS = os.path.join(CLAUDE, "settings.json")
FILES = ["agents/security-master.md", "hooks/security-gate.py", "hooks/security-confirm.py",
         "security/seclib.py", "security/verdict.py"]


def add_hook(cfg, event, matcher, cmd):
    groups = cfg.setdefault("hooks", {}).setdefault(event, [])
    if any(h.get("command") == cmd for g in groups for h in g.get("hooks", [])):
        return
    entry = {"hooks": [{"type": "command", "command": cmd}]}
    if matcher:
        entry["matcher"] = matcher
    groups.append(entry)


def main():
    for rel in FILES:
        dst = os.path.join(CLAUDE, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(os.path.join(SRC, rel), dst)
        if rel.startswith("hooks/") or rel.endswith("verdict.py"):
            os.chmod(dst, 0o755)
    cfg = {}
    if os.path.exists(SETTINGS):
        backup = f"{SETTINGS}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(SETTINGS, backup)
        print(f"backup: {backup}")
        try:
            with open(SETTINGS) as f:
                cfg = json.load(f)
        except json.JSONDecodeError as e:
            sys.exit(f"~/.claude/settings.json is not valid JSON ({e}). Fix it first; nothing was changed.")
        if not isinstance(cfg.get("hooks", {}), dict):
            sys.exit('"hooks" in settings.json is not an object; nothing was changed.')
    py = shlex.quote(sys.executable or "python3")
    add_hook(cfg, "PreToolUse", "Bash|Edit|Write|MultiEdit|NotebookEdit",
             f"{py} -I {os.path.join(CLAUDE, 'hooks/security-gate.py')}")
    add_hook(cfg, "UserPromptSubmit", None,
             f"{py} -I {os.path.join(CLAUDE, 'hooks/security-confirm.py')}")
    tmp = SETTINGS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, SETTINGS)  # atomic: never leaves a half-written settings.json
    print("installed. Restart Claude Code.")


if __name__ == "__main__":
    main()
