#!/usr/bin/env python3
"""The lint must fire on every deliberately bad pattern; zero findings is a failure."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(ROOT, "crypto-misuse.yml")
BAD = os.path.join(ROOT, "bad_examples")
EXPECTED = {"sig-compare-eq", "verify-return-ignored", "verify-in-try-except-pass",
            "mutable-canonicalization", "key-from-env-with-default",
            "truncated-signature-check", "js-signature-eq"}


def main() -> int:
    out = "/tmp/semgrep_selfcheck.json"
    subprocess.run(["semgrep", "scan", "--config", RULES, "--json", "-o", out,
                    "--quiet", BAD], check=False, capture_output=True)
    found = {r["check_id"].split(".")[-1] for r in json.load(open(out)).get("results", [])}
    missing = sorted(EXPECTED - found)
    print(json.dumps({"expected": len(EXPECTED), "found": len(found),
                      "missing": missing, "ok": not missing}, ensure_ascii=False))
    return 0 if not missing else 1


if __name__ == "__main__":
    sys.exit(main())
