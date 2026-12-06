"""Deliberately wrong: every rule in crypto-misuse.yml must fire on this file."""
import hashlib
import hmac
import json
import os


def bad_compare(sig, expected):
    return sig == expected  # sig-compare-eq


def bad_ignored(obj, data):
    obj.verify(data)  # verify-return-ignored


def bad_swallowed(obj, data):
    try:
        obj.verify(data)  # verify-in-try-except-pass
    except Exception:
        pass


def bad_canonical(doc):
    payload = json.dumps(doc)  # mutable-canonicalization
    return payload


def bad_env():
    return os.getenv("SIGNING_KEY", "dev")  # key-from-env-with-default


def bad_truncated(sig, mac):
    return sig[:16] == mac  # truncated-signature-check
