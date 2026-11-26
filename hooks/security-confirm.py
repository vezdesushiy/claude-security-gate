#!/usr/bin/env python3
"""UserPromptSubmit: record the user's "Accept risk N" / "Принимаю риск N"."""
import json, os, re, sys
sys.path.insert(0, os.path.expanduser("~/.claude/security"))

try:
    prompt = json.load(sys.stdin).get("prompt", "")
except Exception:
    sys.exit(0)
if not isinstance(prompt, str):
    sys.exit(0)
# The whole message must be the confirmation: UserPromptSubmit also fires on
# background-agent reports and cross-session messages, which are longer text.
m = re.fullmatch(r"\s*(?:принимаю\s+риск|accept\s+risk)\s*[№#]?\s*([0-9]+)\s*\.?\s*", prompt, re.I)
if not m:
    sys.exit(0)
n = m.group(1)
try:
    import seclib as s
except Exception as e:
    print(f"[security] #{n}: not recorded — the gate is broken ({e}). Tell the user.")
    sys.exit(0)
with s.locked():
    try:
        st = s.load()
    except s.TamperError as e:
        print(f"[security] #{n}: not recorded — {e}")
        sys.exit(0)
    c = st["checks"].get(n)
    if not c or c.get("used"):
        msg = f"#{n}: no such open check"
    elif not c.get("level"):
        msg = f"#{n}: no verdict yet — confirm after the verdict"
    else:
        c["confirms"].append(s.now())
        need = s.NEED[c["level"]]
        s.save(st)
        s.log(f"#{n} CONFIRMED by user {len(c['confirms'])}/{need}")
        msg = (f"#{n}: confirmation {len(c['confirms'])}/{need} ({c['level']}). "
               f"It covers exactly this command and nothing else: {c['cmd']}")
print("[security] " + msg)
