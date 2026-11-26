#!/usr/bin/env python3
"""PostToolUse (Bash): after each command, look for new installs / autostart entries.

Lists the top level of the usual install and autostart locations and compares
with the previous listing (watch.json, signed). Anything new or replaced is
reported to Claude as additionalContext and written to the risk journal, so an
install that slipped past the pre-command gate still surfaces.

Not covered (see README): project-local folders (node_modules, .venv), anything
deeper than the top level of a watched folder.
"""
import glob, hashlib, json, os, stat, subprocess, sys
sys.path.insert(0, os.path.expanduser("~/.claude/security"))
import seclib as s

H = os.path.expanduser("~")
VERSION = 2
WATCH = [
    # autostart
    H + "/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
    H + "/.config/autostart", H + "/.config/systemd/user",
    H + "/Library/Services", H + "/Library/QuickLook",
    # user-level installs
    H + "/bin", H + "/.local/bin", H + "/.local/pipx/venvs", H + "/.local/share/pipx/venvs",
    H + "/.local/share/uv/tools", H + "/.cargo/bin", H + "/go/bin", H + "/.bun/bin",
    H + "/.deno/bin", H + "/.volta/bin", H + "/.docker/cli-plugins", H + "/.npm/_npx",
    H + "/.npm-global/lib/node_modules", "/usr/local/lib/node_modules",
    "/opt/homebrew/lib/node_modules", "/opt/homebrew/Cellar", "/usr/local/Cellar",
    "/opt/homebrew/Caskroom", "/usr/local/Caskroom", "/opt/homebrew/bin", "/usr/local/bin",
    "/Applications", H + "/Applications",
    H + "/.vscode/extensions", H + "/.cursor/extensions",
    # Claude Code extension points: MCP servers / plugins / skills / agents / hooks
    H + "/.claude/plugins", H + "/.claude/skills", H + "/.claude/agents", H + "/.claude/hooks",
]
WATCH_GLOBS = [
    H + "/Library/Python/*/lib/python/site-packages", H + "/Library/Python/*/bin",
    H + "/.local/lib/python*/site-packages",
    H + "/.pyenv/versions/*/lib/python*/site-packages",
    H + "/.nvm/versions/node/*/lib/node_modules",
    H + "/.gem/ruby/*/bin",
    "/opt/homebrew/lib/python*/site-packages",
    "/Library/Frameworks/Python.framework/Versions/*/lib/python*/site-packages",
]
# single files whose content matters: shell startup, SSH access
FILES = [H + "/" + n for n in (".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc",
                               ".bash_profile", ".profile", ".ssh/authorized_keys")]
STORE = os.path.join(s.DIR, "watch.json")
BASELINE_MARK = "WATCH baseline saved"


def entry(folder, name):
    """Folders by name; files and links also by size and time, so a replaced program shows."""
    try:
        st = os.lstat(os.path.join(folder, name))
    except OSError:
        return name
    if stat.S_ISDIR(st.st_mode):
        return name
    return f"{name}|{st.st_size}|{int(st.st_mtime)}"


def crontab():
    try:
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
        return [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
    except Exception:
        return []


def mcp_servers():
    """Names of MCP servers registered in ~/.claude.json (the file itself changes all the time)."""
    try:
        with open(H + "/.claude.json") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return []
    names = list((cfg.get("mcpServers") or {}).keys())
    for proj, pc in (cfg.get("projects") or {}).items():
        if isinstance(pc, dict):
            names += [f"{proj}: {n}" for n in (pc.get("mcpServers") or {})]
    return sorted(names)


def snapshot():
    snap = {}
    places = list(WATCH)
    for pat in WATCH_GLOBS:
        places += glob.glob(pat)
    for d in places:
        try:
            snap[d] = sorted(entry(d, n) for n in os.listdir(d))
        except OSError:
            continue
    for p in FILES:
        try:
            with open(p, "rb") as f:
                snap["file " + p] = [hashlib.sha256(f.read()).hexdigest()[:16]]
        except OSError:
            continue
    snap["crontab"] = crontab()
    snap["MCP servers in ~/.claude.json"] = mcp_servers()
    return snap


def load_prev():
    """-> (previous snapshot or None, problem text or None)."""
    try:
        with open(STORE) as f:
            raw = json.load(f)
    except FileNotFoundError:
        try:
            with open(s.LOG) as f:
                had_baseline = BASELINE_MARK in f.read()
        except OSError:
            had_baseline = False
        return None, ("the previous snapshot (watch.json) is missing" if had_baseline else None)
    except (OSError, ValueError):
        return None, "the previous snapshot (watch.json) is unreadable"
    if not isinstance(raw, dict) or raw.get("_v") != VERSION:
        return None, None  # snapshot from an older version: rebuild quietly
    if not s.signature_ok(raw.get("snap"), raw.get("_sig")):
        return None, "the previous snapshot (watch.json) was changed outside the gate"
    return raw["snap"], None


def diff(prev, cur):
    new = []
    for place, items in cur.items():
        old = set(prev.get(place, []))
        old_names = {x.split("|")[0] for x in old}
        for x in items:
            if x in old:
                continue
            name = x.split("|")[0]
            if place.startswith("file "):
                new.append(f"{place[5:]}: content changed")
            elif name in old_names:
                new.append(f"{place}: {name} (replaced or modified)")
            else:
                new.append(f"{place}: {name}")
    return new


def report(msg):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                             "additionalContext": msg},
                      "systemMessage": msg}, ensure_ascii=False))


def main():
    data = json.load(sys.stdin)
    if data.get("tool_name") != "Bash":
        return
    cmd = (data.get("tool_input") or {}).get("command", "")
    with s.locked():
        cur = snapshot()
        prev, problem = load_prev()
        s.write_private(STORE + ".tmp", json.dumps({"_v": VERSION, "snap": cur, "_sig": s.sign(cur)}))
        os.replace(STORE + ".tmp", STORE)
    if prev is None:
        s.log(BASELINE_MARK + (f" — WARNING: {problem}, after command `{cmd}`" if problem else ""))
        if problem:
            report(f"🛡 SECURITY WATCH: {problem}, so the watcher cannot tell what this command "
                   f"installed. Tell the user right away and name the command.")
        return
    new = diff(prev, cur)
    if not new:
        return
    s.log(f"NEW after command `{cmd}`: " + "; ".join(new))
    report("🛡 SECURITY WATCH: after this command new or changed items appeared in "
           "install/autostart locations:\n- " + "\n- ".join(new[:20]) +
           (f"\n… and {len(new) - 20} more (see the risk journal)" if len(new) > 20 else "") +
           "\nIf this was not an approved install, tell the user right away, quoting this list.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass  # a watcher must never break the user's session
