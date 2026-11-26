#!/usr/bin/env python3
"""Record security-master verdict: verdict.py <N> <green|yellow|red> "<summary>" """
import os, sys
sys.path.insert(0, os.path.expanduser("~/.claude/security"))
import seclib as s

RANK = {"green": 0, "yellow": 1, "red": 2}
if len(sys.argv) < 4 or sys.argv[2] not in RANK:
    sys.exit('usage: verdict.py <N> <green|yellow|red> "<summary>"')
n, level, summary = sys.argv[1], sys.argv[2], " ".join(sys.argv[3:])
with s.locked():
    try:
        st = s.load()
    except s.TamperError as e:
        sys.exit(str(e))
    c = st["checks"].get(n)
    if not c:
        sys.exit(f"no check #{n}")
    if c.get("used"):
        sys.exit(f"#{n} is already closed")
    if c.get("level") and RANK[level] < RANK[c["level"]]:
        sys.exit(f"#{n} already {c['level']}; verdict can't be lowered")
    c["level"], c["summary"] = level, summary
    c["confirms"] = []  # confirmations given before this verdict do not count
    s.save(st)
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}[level]
    s.log(f"#{n} VERDICT {mark} {level}: {summary}")
# The verdict is tied to a number; print what that number really stands for, so a
# reviewer who was handed a different command text notices the mismatch.
print(f"#{n} -> {level}\nThis verdict applies to exactly this command:\n{c['cmd']}\n"
      f"If that is not the text you reviewed, record red for #{n} now and say so in your report.")
