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
