#!/usr/bin/env python3
"""Compare our canonicalisation with the RFC 8785 reference test data."""
import json
import os
import sys

import rfc8785
from mandate.core import jcs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = os.path.join(ROOT, "vendor", "json-canonicalization", "testdata")


def main() -> int:
    base = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "--ref" else DEFAULT
    src = os.path.join(base, "input")
    out = os.path.join(base, "output")
    if not os.path.isdir(src):
        print(json.dumps({"ok": False, "err": "no_testdata", "path": base}))
        return 2
    ok = bad = 0
    for name in sorted(os.listdir(src)):
        if not name.endswith(".json"):
            continue
        raw = open(os.path.join(src, name), "rb").read()
        try:
            doc = json.loads(raw)
        except Exception:
            continue
        want_path = os.path.join(out, name)
        if not os.path.exists(want_path):
            continue
        want = open(want_path, "rb").read().decode("utf-8").strip()
        got = jcs(doc)
        if got == want:
            ok += 1
        else:
            bad += 1
            if bad <= 5:
                print("  DIFF %s" % name)
                print("    want: %s" % want[:120])
                print("    got : %s" % got[:120])
    print(json.dumps({"ok": bad == 0, "passed": ok, "failed": bad}))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
