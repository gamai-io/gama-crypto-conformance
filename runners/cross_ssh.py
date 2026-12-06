#!/usr/bin/env python3
"""Run the OpenSSH-signed fixtures through our Python verifier (the second implementation)."""
import json
import os
import sys

from mandate.sshverify import verify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "fixtures", "sshsig_fixtures.json")


def main() -> int:
    fixtures = json.load(open(PATH, encoding="utf-8"))
    passed = failed = 0
    names = []
    for f in fixtures:
        got = verify(f["payload"], f["sshsig"], f["namespace"], bytes.fromhex(f["pubkey"]))
        want = f["expect"] == "valid"
        if got == want:
            passed += 1
        else:
            failed += 1
            names.append(f["name"])
    print(json.dumps({"total": len(fixtures), "passed": passed, "failed": failed,
                      "failures": names}, ensure_ascii=False))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
