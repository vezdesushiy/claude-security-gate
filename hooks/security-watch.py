#!/usr/bin/env python3
"""PostToolUse (Bash): after each command, look for new installs / autostart entries.

Lists the top level of the usual install and autostart locations and compares
with the previous listing (watch.json). Anything new is reported to Claude as
additionalContext and written to the risk journal, so an install that slipped
past the pre-command gate (variables, aliases, nested scripts) still surfaces.
"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.expanduser("~/.claude/security"))
import seclib as s

H = os.path.expanduser("~")
WATCH = [
    # autostart
    H + "/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
    H + "/.config/autostart", H + "/.config/systemd/user",
    # user-level installs
    H + "/.local/bin", H + "/.local/pipx/venvs", H + "/.local/share/pipx/venvs",
    H + "/.local/share/uv/tools", H + "/.cargo/bin", H + "/go/bin", H + "/.bun/bin",
    H + "/.npm-global/lib/node_modules", "/usr/local/lib/node_modules",
    "/opt/homebrew/lib/node_modules", "/opt/homebrew/Cellar", "/usr/local/Cellar",
    "/opt/homebrew/Caskroom", "/usr/local/Caskroom",
    # MCP servers / plugins
    H + "/.claude/plugins",
]
STORE = os.path.join(s.DIR, "watch.json")


def user_site():
    try:
        out = subprocess.run([sys.executable, "-m", "site", "--user-site"],
                             capture_output=True, text=True, timeout=5).stdout.strip()
        return [out] if out else []
    except Exception:
        return []


def crontab():
    try:
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
        return [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
    except Exception:
        return []


def snapshot():
    snap = {}
    for d in WATCH + user_site():
        try:
            snap[d] = sorted(os.listdir(d))
        except OSError:
            continue
    snap["crontab"] = crontab()
    return snap


def main():
    data = json.load(sys.stdin)
    if data.get("tool_name") != "Bash":
        return
    cur = snapshot()
    try:
        with open(STORE) as f:
            prev = json.load(f)
    except (OSError, ValueError):
        prev = None
    os.makedirs(s.DIR, exist_ok=True)
    tmp = STORE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cur, f)
    os.replace(tmp, STORE)
    if prev is None:
        return  # first run: baseline only
    new = []
    for place, items in cur.items():
        old = set(prev.get(place, []))
        new += [f"{place}: {x}" for x in items if x not in old]
    if not new:
        return
    cmd = (data.get("tool_input") or {}).get("command", "")
    s.log(f"NEW after command `{cmd}`: " + "; ".join(new))
    msg = ("🛡 SECURITY WATCH: after this command new items appeared in install/autostart "
           "locations:\n- " + "\n- ".join(new[:20]) +
           "\nIf this was not an approved install, tell the user right away, quoting this list.")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                             "additionalContext": msg},
                      "systemMessage": msg}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass  # a watcher must never break the user's session
