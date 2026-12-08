"""Every regex in server.py must stay fast on hostile page text: one slow pattern blocks the event
loop and with it every session and the OAuth endpoints.

Run: .venv/bin/python tests/redos_test.py
"""

import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import server  # noqa: E402

N = 50_000
BUDGET = 1.5  # seconds per pattern per input; a quadratic pattern takes minutes at this size
HOSTILE = ["a" * N, "a." * N, "a-" * N, "<script " * (N // 8), "sv=2020-01-01&" * (N // 14), "key=" * (N // 4),
           "$" * N, "/" * N, "'a" * N, "a=" * N, "ab_" * (N // 3), "x" + " " * N, "${" * N, "http://" * (N // 7),
           "{\"a\":" * (N // 5), "10." * N, "AC" * N, "eyJ" * N]

patterns = {f"_SECRET_PATTERNS.{k}": rx for k, _, rx in server._SECRET_PATTERNS}
patterns.update({k: v for k, v in vars(server).items() if isinstance(v, re.Pattern)})

slow = []
for name, rx in patterns.items():
    for text in HOSTILE:
        t = time.monotonic()
        for _ in rx.finditer(text):
            pass
        took = time.monotonic() - t
        if took > BUDGET:
            slow.append((name, text[:12], round(took, 2)))
            break
assert not slow, f"slow regexes: {slow}"
print(f"redos_test: OK ({len(patterns)} patterns x {len(HOSTILE)} inputs)")
