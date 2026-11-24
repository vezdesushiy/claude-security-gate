#!/usr/bin/env python3
"""Record security-master verdict: verdict.py <N> <green|yellow|red> "<summary>" """
import sys
sys.path.insert(0, __import__("os").path.expanduser("~/.claude/security"))
import seclib as s

n, level, summary = sys.argv[1], sys.argv[2], " ".join(sys.argv[3:])
if level not in ("green", "yellow", "red"):
    sys.exit("level must be green|yellow|red")
st = s.load()
c = st["checks"].get(n)
if not c:
    sys.exit(f"no check #{n}")
if c.get("level") and {"green": 0, "yellow": 1, "red": 2}[level] < {"green": 0, "yellow": 1, "red": 2}[c["level"]]:
    sys.exit(f"#{n} already {c['level']}; verdict can't be lowered")
c["level"], c["summary"] = level, summary
c["confirms"] = []  # confirmations given before this verdict do not count
s.save(st)
mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}[level]
s.log(f"№{n} ВЕРДИКТ {mark} {level}: {summary}")
print(f"#{n} -> {level}")
