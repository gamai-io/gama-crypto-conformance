# AARM R5 — evidence package

The AARM conformance test R5 asks for a tamper-evident receipt and an offline signature
verification. This maps each requirement to an artefact and a command, so a reviewer can
re-run it.

| requirement | our artefact | command | expected |
|---|---|---|---|
| tamper-evident record | `gamai.receipt/1` envelope, `receipt_hash = sha256(canonical(without hash, sig, witnesses))` | mutate one field, run verifier | `ok:false`, exit 1 |
| signature over the record | Ed25519 (and ML-DSA-65 in hybrid) | `gama-decision receipt verify valid.json` | `ok:true` |
| offline verification | no network calls in the verifier | run with network disabled | same result |
| witness (second party) | `witnesses[]`, each signs `receipt_hash` | remove a witness, require `min_witnesses=1` | `ok:false` |
| policy binding | `policy_hash` + `policy_revision` in the receipt | change one rule, re-sign | `policy_revision` changes |
| effect record | `EffectProbe` diffs file/SQL state inside the mandate | `python3 -m gama_decision.bench_effect --n 120` | detection 60/60, FP 0 |
| coverage honesty | `coverage: enforced / observed / self_reported` | read a receipt | field present |
| no silent success | `verify_witnesses` requires at least one real witness | empty witness list | `ok:false` |

## Known gaps against R5

- No transparency service / anchor network beyond the public witness.
- Side-channel behaviour not measured.
- The hybrid Ed25519+ML-DSA composition is a migration mechanism, not a standardised composite.

## Reproduce

```bash
git clone https://github.com/gamai-io/gama-crypto-conformance
cd gama-crypto-conformance && python3 runners/rfc8032.py && python3 runners/wycheproof.py
pip install gama-decision-os==3.2.2
gama-decision receipt verify scitt/vectors/valid.json
```
