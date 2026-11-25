"""Shared state + journal for the security gate.

state.json carries an HMAC signature; the key lives in .key (0600) next to it.
A state file edited by hand fails the signature check -> TamperError, and every
hook then refuses to trust it until the user deletes state.json on purpose.
"""
import datetime, hashlib, hmac, json, os, secrets

DIR = os.path.join(os.path.expanduser("~"), ".claude", "security")
STATE = os.path.join(DIR, "state.json")
KEY = os.path.join(DIR, ".key")
LOG = os.path.join(DIR, "risk-log.md")
NEED = {"green": 1, "yellow": 1, "red": 2}  # owner confirmations per verdict level
TAMPERED = ("journal ~/.claude/security/state.json was changed outside the gate "
            "(signature mismatch). All checks are frozen. If you did not edit it yourself, "
            "treat this as an attack. To start over, delete state.json by hand.")


class TamperError(Exception):
    pass


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")


def cmd_hash(cmd):
    return hashlib.sha256(cmd.strip().encode()).hexdigest()[:16]


def _key(create):
    try:
        with open(KEY, "rb") as f:
            return f.read()
    except FileNotFoundError:
        if not create:
            return None
    os.makedirs(DIR, exist_ok=True)
    k = secrets.token_bytes(32)
    fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def _sign(key, st):
    body = json.dumps(st, ensure_ascii=False, sort_keys=True).encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def load():
    try:
        with open(STATE) as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {"next": 1, "checks": {}}
    except ValueError:
        raise TamperError(TAMPERED)
    key = _key(create=False)
    sig = raw.pop("_sig", None) if isinstance(raw, dict) else None
    if key is None and sig is None:
        # Unsigned file from a pre-signature version (or key + state replaced together):
        # keep the history, but open checks lose verdicts and confirmations.
        for c in raw.get("checks", {}).values():
            if not c.get("used"):
                c["level"], c["confirms"] = None, []
        return raw
    if key is None or sig is None or not hmac.compare_digest(sig, _sign(key, raw)):
        raise TamperError(TAMPERED)
    return raw


def save(st):
    key = _key(create=True)
    out = dict(st, _sig=_sign(key, st))
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE)


def new_check(st, cmd, cwd):
    n = st["next"]
    st["next"] = n + 1
    st["checks"][str(n)] = {"n": n, "hash": cmd_hash(cmd), "cmd": cmd, "cwd": cwd,
                            "created": now(), "level": None, "confirms": []}
    log(f"#{n} STOPPED for review ({cwd}): `{cmd}`")
    return n


def log(line):
    os.makedirs(DIR, exist_ok=True)
    new = not os.path.exists(LOG)
    with open(LOG, "a") as f:
        if new:
            f.write("# Risk journal (security-master)\n\n")
        f.write(f"- {now()} — {line}\n")
