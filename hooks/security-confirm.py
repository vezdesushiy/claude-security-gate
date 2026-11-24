#!/usr/bin/env python3
"""UserPromptSubmit: record owner's «Принимаю риск N» (one per message)."""
import json, re, sys
sys.path.insert(0, __import__("os").path.expanduser("~/.claude/security"))
import seclib as s

prompt = json.load(sys.stdin).get("prompt", "")
nums = set(re.findall(r"(?:принимаю\s+риск|accept\s+risk)\s*[№#]?\s*(\d+)", prompt, re.I))
if not nums:
    sys.exit(0)
st = s.load()
out = []
for n in nums:
    c = st["checks"].get(n)
    if not c or c.get("used"):
        out.append(f"№{n}: нет такой открытой проверки")
        continue
    if not c.get("level"):
        out.append(f"№{n}: вердикта ещё нет, подтвердите после него")
        continue
    c["confirms"].append(s.now())
    need = {"green": 0, "yellow": 1, "red": 2}[c["level"]]
    s.log(f"№{n} ПОДТВЕРЖДЕНИЕ пользователя {len(c['confirms'])}/{need}")
    out.append(f"№{n}: подтверждение {len(c['confirms'])}/{need}")
s.save(st)
print("[security] " + "; ".join(out))
