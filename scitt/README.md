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
pip install gama-decision-os==3.2.2
```

Four vectors, four documented results:

| file | command | result |
|---|---|---|
| `vectors/valid.json` | `gama-decision receipt verify` | `{"ok": true, "bad": []}`, exit 0 |
| `vectors/tampered.json` | same | `{"ok": false, "bad": [1]}`, exit 1 |
| `vectors/chain.json` | `gama-decision receipt chain` | `ok:false, first_bad: {index: 2, reason: "chain"}` — both envelopes verify on their own, the link does not |
| `vectors/unwitnessed.json` | `gama-decision receipt verify` | `{"ok": false, "bad": [1]}`, exit 1 — an envelope with an empty witness list is not "witnessed" |

Measured with 3.2.0 on 2026-12-06:

```console
$ gama-decision receipt verify scitt/vectors/valid.json        # {"ok": true, "checked": 1, "bad": []}   rc=0
$ gama-decision receipt verify scitt/vectors/tampered.json     # {"ok": false, "checked": 1, "bad": [1]}  rc=1
$ gama-decision receipt chain  scitt/vectors/chain.json        # rc=1, first_bad index 2 "chain"
$ gama-decision receipt verify scitt/vectors/unwitnessed.json  # {"ok": false, "checked": 1, "bad": [1]}  rc=1
```

The chain vector is the interesting one: each envelope is internally valid, so a verifier that
checks only signatures passes both. The link between them is what breaks.

## Interop questions we would bring to a hackathon

1. Is the signed projection defined as "everything except these fields", or as an explicit
   list? We use the exclusion list; the difference is a field-injection surface.
2. Does the receipt bind the *effect* or only the record? Ours carries `coverage`
   (`enforced` / `observed` / `self_reported`) so a verifier can tell them apart.
3. How is a witness represented when the witness signs a bare hash rather than an envelope?
   We added `verify_witnesses_for_digest` for exactly that case.
