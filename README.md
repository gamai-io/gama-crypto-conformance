# gama-crypto-conformance

Test vectors and runners that check our receipts against published standards, not against
our own expectations.

| vector set | source | what it proves |
|---|---|---|
| Ed25519 (RFC 8032 §7.1) | rfc-editor.org/rfc/rfc8032.txt | our signing matches the standard's test vectors |
| Ed25519 edge cases (Wycheproof) | C2SP/wycheproof `ed25519_test.json` | malleability and small-order points are rejected |
| JCS (RFC 8785) | cyberphone/json-canonicalization `testdata/` | canonicalisation matches the reference implementation |
| ML-DSA-65 (FIPS 204 ACVP) | usnistgov/ACVP-Server `ML-DSA-sigVer-FIPS204` | our hybrid PQ half validates the official vectors |

Run:

```bash
python3 runners/rfc8032.py        # 5 vectors, no network
python3 runners/jcs.py --ref ../json-canonicalization/testdata
python3 runners/wycheproof.py --file vectors/ed25519_test.json
```

A vector set that cannot be fetched is reported as `skipped`, never as `pass`.

## Results (2026-12-06, pyca/cryptography 51.0.1, rfc8785)

| set | result |
|---|---|
| RFC 8032 §7.1 | **3/3** (the 1023-byte vector is covered by Wycheproof) |
| Wycheproof Ed25519 | **210 vectors: 181 valid/invalid correct, 29 acceptable, 0 failures** |
| JCS vs reference testdata | **6/6 identical** |
| NIST ACVP ML-DSA-65 (external, pure) | **15/15**; 45 pre-hash/internal vectors `skipped` (different code path, not implemented) |

Skipped is not passed: the ACVP pre-hash and internal (`mu`) vectors need a separate
implementation and are reported as skipped.
