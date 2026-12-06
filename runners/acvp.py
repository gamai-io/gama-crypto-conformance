#!/usr/bin/env python3
"""NIST ACVP ML-DSA-65 signature verification vectors (FIPS 204, external, pure)."""
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric import mldsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT = os.path.join(ROOT, "vectors", "acvp_mldsa_sigver_prompt.json")
EXPECTED = os.path.join(ROOT, "vectors", "acvp_mldsa_sigver_expected.json")


def main() -> int:
    if not (os.path.exists(PROMPT) and os.path.exists(EXPECTED)):
        print(json.dumps({"ok": False, "err": "no_vectors",
                          "hint": "fetch ML-DSA-sigVer-FIPS204 prompt.json and expectedResults.json"}))
        return 2
    prompt = json.load(open(PROMPT, encoding="utf-8"))
    expected = json.load(open(EXPECTED, encoding="utf-8"))
    verdicts = {}
    for group in expected.get("testGroups", []):
        for case in group.get("tests", []):
            verdicts[case["tcId"]] = bool(case["testPassed"])

    total = passed = skipped = 0
    failures = []
    for group in prompt.get("testGroups", []):
        if group.get("parameterSet") != "ML-DSA-65":
            continue
        # We implement external, pure verification. Pre-hash and internal (mu) groups need a
        # different code path and are reported as skipped instead of silently passing.
        if (group.get("signatureInterface") != "external"
                or group.get("preHash") not in (None, "pure")
                or "mu" in (group.get("tests") or [{}])[0]):
            skipped += len(group.get("tests") or [])
            continue
        for case in group.get("tests", []):
            total += 1
            pk = bytes.fromhex(case["pk"])
            msg = bytes.fromhex(case["message"])
            sig = bytes.fromhex(case["signature"])
            ctx = bytes.fromhex(case["context"]) if case.get("context") else None
            try:
                pub = mldsa.MLDSA65PublicKey.from_public_bytes(pk)
                pub.verify(sig, msg, ctx)
                got = True
            except Exception:
                got = False
            want = verdicts.get(case["tcId"])
            if got == want:
                passed += 1
            else:
                failures.append({"tcId": case["tcId"], "expected": want, "got": got})
    print(json.dumps({"total": total, "passed": passed, "skipped": skipped,
                      "failed": len(failures), "failures": failures[:5]}, ensure_ascii=False))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
