"""Shared state + journal for the security gate."""
import hashlib, json, os, datetime

DIR = os.path.join(os.path.expanduser("~"), ".claude", "security")
STATE = os.path.join(DIR, "state.json")
LOG = os.path.join(DIR, "risk-log.md")


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")


def cmd_hash(cmd):
    return hashlib.sha256(cmd.strip().encode()).hexdigest()[:16]


def load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"next": 1, "checks": {}}


def save(st):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE)


def new_check(st, cmd, cwd):
    n = st["next"]
    st["next"] = n + 1
    st["checks"][str(n)] = {"n": n, "hash": cmd_hash(cmd), "cmd": cmd, "cwd": cwd,
                            "created": now(), "level": None, "confirms": []}
    log(f"№{n} ОСТАНОВЛЕНО на проверку ({cwd}): `{cmd}`")
    return n


def log(line):
    new = not os.path.exists(LOG)
    with open(LOG, "a") as f:
        if new:
            f.write("# Журнал рисков (security-master)\n\n")
        f.write(f"- {now()} — {line}\n")
