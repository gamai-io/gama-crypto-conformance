# SCITT interop: offline receipt verifier

SCITT asks implementers to state the draft they implement "to enable interoperable testing".
This is our statement, with the artefacts that make it checkable.

- Draft: `draft-lemonnier-scitt-decision-provenance-03` (decision record binding) and
  `draft-birkholz-scitt-receipts` for the receipt shape. We implement the verification side,
  not a transparency service.
- What we verify: a signed decision record (JCS canonical JSON) plus a hash chain
  (`prev` → `receipt_hash`), with Ed25519 and optionally ML-DSA-65.
- What we do **not** do: issue SCITT receipts, run a transparency service, or claim
  "SCITT-compliant" beyond the draft named above.

## Run

```bash
pip install gama-decision-os==3.2.0
gama-decision receipt verify vectors/valid.json
# {"ok": true, "checked": 1, "bad": []}

gama-decision receipt verify vectors/tampered.json
# {"ok": false, "checked": 1, "bad": [1]}    exit 1
```

`vectors/` holds one valid and three invalid envelopes (tampered subject, broken chain,
unwitnessed receipt when a witness is required). Any implementation should return the same
pass/fail pattern; the command exits non-zero on any invalid case.

## Interop questions we would bring to a hackathon

1. Is the signed projection defined as "everything except these fields", or as an explicit
   list? We use the exclusion list; the difference is a field-injection surface.
2. Does the receipt bind the *effect* or only the record? Ours carries `coverage`
   (`enforced` / `observed` / `self_reported`) so a verifier can tell them apart.
3. How is a witness represented when the witness signs a bare hash rather than an envelope?
   We added `verify_witnesses_for_digest` for exactly that case.
