"""Shared state + journal for the security gate.

state.json carries an HMAC signature; the key lives in .key (0600) next to it.
A state file edited by hand fails the signature check -> TamperError, and every
hook then refuses to trust it until the user deletes state.json on purpose.
"""
import contextlib, datetime, hashlib, hmac, json, os, secrets

DIR = os.path.join(os.path.expanduser("~"), ".claude", "security")
STATE = os.path.join(DIR, "state.json")
KEY = os.path.join(DIR, ".key")
LOG = os.path.join(DIR, "risk-log.md")
LOCK = os.path.join(DIR, ".lock")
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


def ensure_dir():
    """The folder holds full command texts (maybe tokens): owner-only."""
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(DIR, 0o700)
    except OSError:
        pass


def write_private(path, text, append=False):
    """Create/overwrite a file readable only by the owner."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "a" if append else "w") as f:
        f.write(text)
    try:
        os.chmod(path, 0o600)  # also fixes files created by older versions
    except OSError:
        pass


@contextlib.contextmanager
def locked():
    """One hook at a time reads-changes-writes the state (two parallel tool calls
    otherwise hand the same check number to two different commands)."""
    import fcntl
    ensure_dir()
    fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock, also on sys.exit inside the block


def _key(create):
    try:
        with open(KEY, "rb") as f:
            return f.read()
    except FileNotFoundError:
        if not create:
            return None
    ensure_dir()
    k = secrets.token_bytes(32)
    fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def _sign(key, st):
    body = json.dumps(st, ensure_ascii=False, sort_keys=True).encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def sign(obj):
    """Signature for other gate files (the watch snapshot)."""
    return _sign(_key(create=True), obj)


def signature_ok(obj, sig):
    key = _key(create=False)
    return bool(key and isinstance(sig, str) and hmac.compare_digest(sig, _sign(key, obj)))


def load():
    try:
        with open(STATE) as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {"next": 1, "checks": {}}
    except ValueError:
        raise TamperError(TAMPERED)
    if not isinstance(raw, dict):
        raise TamperError(TAMPERED)
    key = _key(create=False)
    sig = raw.pop("_sig", None)
    if key is None and sig is None:
        # Unsigned file from a pre-signature version (or key + state replaced together):
        # keep the history, but open checks lose verdicts and confirmations.
        for c in raw.get("checks", {}).values():
            if not c.get("used"):
                c["level"], c["confirms"] = None, []
        raw.setdefault("next", 1)
        raw.setdefault("checks", {})
        return raw
    if key is None or sig is None or not hmac.compare_digest(sig, _sign(key, raw)):
        raise TamperError(TAMPERED)
    return raw


def save(st):
    key = _key(create=True)
    out = dict(st, _sig=_sign(key, st))
    tmp = STATE + ".tmp"
    write_private(tmp, json.dumps(out, ensure_ascii=False, indent=1))
    os.replace(tmp, STATE)


def new_check(st, cmd, cwd):
    n = st["next"]
    st["next"] = n + 1
    st["checks"][str(n)] = {"n": n, "hash": cmd_hash(cmd), "cmd": cmd, "cwd": cwd,
                            "created": now(), "level": None, "confirms": []}
    log(f"#{n} STOPPED for review ({cwd}): `{cmd}`")
    return n


def log(line):
    ensure_dir()
    head = "" if os.path.exists(LOG) else "# Risk journal (security-master)\n\n"
    write_private(LOG, f"{head}- {now()} — {line}\n", append=True)
