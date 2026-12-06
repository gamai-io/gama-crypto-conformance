# Review pack

Everything a reviewer needs, in one place. Nothing here is a claim beyond what the artefacts
show; the test results live in this repository's CI.

## Scope

| item | commit | files |
|---|---|---|
| mandate signing/verification | `gamai-io/gama-mandate` @ `v1.1.1` | `mandate/{sign,verify,core,sshverify,pq,keys,hardware}.py` |
| decision receipts and witness | `gamai-io/gama-decision-os` @ `v1.15.1` | `gama_decision/{receipt_compat,witness,witness_server,policy_sign}.py` |
| test vectors | this repo | `runners/*.py`, `fixtures/`, `lint/` |

## Evidence already in CI

- RFC 8032 §7.1 vectors: 3/3
- Wycheproof Ed25519: 210 vectors, 181 correct, 29 acceptable, 0 failures
- JCS against the reference test data: 6/6 identical
- NIST ACVP ML-DSA-65 (external, pure): 15/15; 45 pre-hash/internal vectors skipped (not implemented)
- SSHSIG cross-implementation: Go and Python agree on 4/4 fixtures signed by OpenSSH
- Misuse lint: 7/7 rules fire on deliberately bad examples, 0 findings on four repositories

## Questions for the reviewer

1. Is the signature exclusion list in `mandate/core.py` (`RECEIPT_SIGN_EXCLUDE`) safe against
   field-injection that changes semantics without changing the signed projection?
2. Is the SSHSIG signed-bytes construction implemented correctly for both `sha256` and
   `sha512`, including the `reserved` field?
3. Does the hybrid `require=either` path admit a downgrade an attacker can force?
4. Can two different judgments produce the same `bound_hash` in `gama_decision/policy.py`?
5. Is the witness model sound: witnesses sign the envelope hash only, and the hash excludes
   `sig` and `witnesses`?
6. Are there timing or error-path leaks in the JCS canonicaliser or the parse-before-verify order?

## What we know is wrong or missing

- no formal verification; no side-channel measurement
- hybrid Ed25519+ML-DSA is a migration mechanism, not a standardised composite
- ACLVP pre-hash and internal `mu` interfaces are not implemented
- the observer problem (a lying recorder) is documented, not solved

## Access

Public repos, MIT/Apache-2.0. No NDA required for the code; a review report can be published
with our responses. Contact through the repository security policy.
