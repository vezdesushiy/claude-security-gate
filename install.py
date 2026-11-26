#!/usr/bin/env python3
"""Install / uninstall security-gate in ~/.claude.

  python3 install.py               install (backs up settings.json first)
  python3 install.py --dry-run     show what would change, touch nothing
  python3 install.py --uninstall   remove our hooks and files (asks before deleting the journal)
  python3 install.py --uninstall --purge   also delete ~/.claude/security without asking
"""
import sys

if sys.version_info < (3, 8):
    sys.exit("security-gate needs Python 3.8 or newer (found %d.%d)." % sys.version_info[:2])

import json, os, shlex, shutil, time  # noqa: E402

SRC = os.path.dirname(os.path.abspath(__file__))
CLAUDE = os.path.expanduser("~/.claude")
SETTINGS = os.path.join(CLAUDE, "settings.json")
SEC_DIR = os.path.join(CLAUDE, "security")
FILES = ["agents/security-master.md", "hooks/security-gate.py", "hooks/security-confirm.py",
         "hooks/security-watch.py", "security/seclib.py", "security/verdict.py"]
HOOKS = [("PreToolUse", "Bash|Edit|Write|MultiEdit|NotebookEdit", "hooks/security-gate.py"),
         ("PostToolUse", "Bash", "hooks/security-watch.py"),
         ("UserPromptSubmit", None, "hooks/security-confirm.py")]


def ours(cmd):
    return any(cmd.rstrip().strip("'\"").endswith(rel) for _, _, rel in HOOKS)


def load_settings():
    if not os.path.exists(SETTINGS):
        return {}
    try:
        with open(SETTINGS) as f:
            cfg = json.load(f)
    except json.JSONDecodeError as e:
        sys.exit(f"~/.claude/settings.json is not valid JSON ({e}). Fix it first; nothing was changed.")
    if not isinstance(cfg, dict) or not isinstance(cfg.get("hooks", {}), dict):
        sys.exit('settings.json or its "hooks" is not an object; nothing was changed.')
    return cfg


def backup():
    if not os.path.exists(SETTINGS):
        return
    base = f"{SETTINGS}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    path, i = base, 1
    while os.path.exists(path):  # never overwrite an earlier backup
        path, i = f"{base}-{i}", i + 1
    shutil.copy2(SETTINGS, path)
    print(f"backup: {path}")


def save_settings(cfg):
    os.makedirs(CLAUDE, exist_ok=True)
    tmp = SETTINGS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, SETTINGS)  # atomic: never leaves a half-written settings.json


def add_hooks(cfg):
    py = shlex.quote(sys.executable or "python3")
    added = []
    for event, matcher, rel in HOOKS:
        groups = cfg.setdefault("hooks", {}).setdefault(event, [])
        if any(ours(h.get("command", "")) for g in groups for h in g.get("hooks", [])):
            continue
        entry = {"hooks": [{"type": "command",
                            "command": f"{py} -I {shlex.quote(os.path.join(CLAUDE, rel))}"}]}
        if matcher:
            entry["matcher"] = matcher
        groups.append(entry)
        added.append(f"{event}: {rel}")
    return added


def remove_hooks(cfg):
    removed = []
    for event, groups in list(cfg.get("hooks", {}).items()):
        keep = []
        for g in groups:
            hs = [h for h in g.get("hooks", []) if not ours(h.get("command", ""))]
            if len(hs) != len(g.get("hooks", [])):
                removed.append(event)
            if hs:
                keep.append(dict(g, hooks=hs))
        if keep:
            cfg["hooks"][event] = keep
        else:
            del cfg["hooks"][event]
    return removed


def install(dry):
    cfg = load_settings()
    added = add_hooks(cfg)
    for rel in FILES:
        print("would copy" if dry else "copy", "->", os.path.join("~/.claude", rel))
    print("hooks to add:", added or "none (already installed)")
    if dry:
        return
    for rel in FILES:
        dst = os.path.join(CLAUDE, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(os.path.join(SRC, rel), dst)
        if rel.startswith("hooks/") or rel.endswith("verdict.py"):
            os.chmod(dst, 0o755)
    if added:
        backup()
        save_settings(cfg)
    print("installed. Restart Claude Code.")


def uninstall(dry, purge):
    cfg = load_settings()
    removed = remove_hooks(cfg)
    print("hooks to remove:", removed or "none")
    present = [rel for rel in FILES if os.path.exists(os.path.join(CLAUDE, rel))]
    for rel in present:
        print("would delete" if dry else "delete", "->", os.path.join("~/.claude", rel))
    if dry:
        if os.path.isdir(SEC_DIR):
            print("would ask before deleting ~/.claude/security (your risk journal)")
        return
    if removed:
        backup()
        save_settings(cfg)
    for rel in present:
        os.remove(os.path.join(CLAUDE, rel))
    if os.path.isdir(SEC_DIR):
        if purge:
            ans = "y"
        elif sys.stdin.isatty():
            ans = input("Delete ~/.claude/security with your risk journal? [y/N] ")
        else:
            ans = "n"
        if ans.strip().lower() == "y":
            shutil.rmtree(SEC_DIR)
            print("deleted ~/.claude/security")
        else:
            print("kept ~/.claude/security (risk journal)")
    print("uninstalled. Restart Claude Code.")


def main(argv):
    if set(argv) - {"--dry-run", "--uninstall", "--purge"}:
        sys.exit(__doc__)
    dry = "--dry-run" in argv
    if "--uninstall" in argv:
        uninstall(dry, "--purge" in argv)
    else:
        install(dry)


if __name__ == "__main__":
    main(sys.argv[1:])
