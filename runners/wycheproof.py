#!/usr/bin/env python3
"""Wycheproof Ed25519 verification vectors: valid signatures, malleability, small-order keys."""
import base64
import json
import os
import sys


def b64(text: str) -> bytes:
    text = (text or "").strip()
    if len(text) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    path = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "--file" else \
        os.path.join(ROOT, "vectors", "ed25519_test.json")
    if not os.path.exists(path):
        print(json.dumps({"ok": False, "err": "no_vectors", "path": path}))
        return 2
    data = json.load(open(path, encoding="utf-8"))
    total = passed = acceptable = 0
    failures = []
    for group in data.get("testGroups", []):
        pk = b64(group["publicKey"]["pk"])
        for case in group.get("tests", []):
            total += 1
            msg = b64(case["msg"])
            sig = b64(case["sig"])
            verdict = case.get("result")
            if verdict == "acceptable":
                acceptable += 1
                continue
            expect = verdict == "valid"
            try:
                Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
                got = True
            except Exception:
                got = False
            if got == expect:
                passed += 1
            else:
                failures.append({"tcId": case.get("tcId"), "result": case.get("result"),
                                 "flags": case.get("flags"), "got": got})
    print(json.dumps({"total": total, "passed": passed, "acceptable": acceptable,
                      "failed": len(failures), "failures": failures[:5]}, ensure_ascii=False))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
