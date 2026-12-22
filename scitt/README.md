# SCITT interop: offline receipt verifier

SCITT asks implementers to state the draft they implement "to enable interoperable testing".
This is our statement, with the artefacts that make it checkable.

- Draft: `draft-lemonnier-scitt-decision-provenance-03` (decision record binding) and
  `draft-birkholz-scitt-receipts` for the receipt shape. We implement the verification side,
  not a transparency service.
- What we verify: a signed decision record (JCS canonical JSON) plus a hash chain
  (`prev` → `receipt_hash`), with Ed25519 (issuer signature) and optionally ML-DSA-65, and a witness list.
- What we do **not** do: issue SCITT receipts, run a transparency service, or claim
  "SCITT-compliant" beyond the draft named above.

## Run

```bash
pip install gama-decision-os==3.3.2
```

Seven vectors, seven documented results. (The `signed`, `altered_sig` and `empty_witnesses`
vectors were added 2026-12-22 after Laurent Lemonnier's review in ietf-wg-scitt/examples#9.)

| file | command | result | what it shows |
|---|---|---|---|
| `vectors/valid.json` | `gama-decision receipt verify` | `{"ok": true, "bad": []}`, exit 0 | hash only — `sig` is null and there is no witness; not a signed approval |
| `vectors/signed.json` | `gama-decision receipt verify` | `{"ok": true, "bad": []}`, exit 0 | Ed25519 issuer signature verified against `issuer.public_key` |
| `vectors/altered_sig.json` | same | `{"ok": false, "bad": [1]}`, exit 1 | one altered signature byte is rejected |
| `vectors/tampered.json` | same | `{"ok": false, "bad": [1]}`, exit 1 | subject changed after hashing |
| `vectors/chain.json` | `gama-decision receipt chain` | `ok:false, first_bad: {index: 2, reason: "chain"}` | both envelopes verify on their own, the link does not |
| `vectors/unwitnessed.json` | `gama-decision receipt verify` | `{"ok": false, "bad": [1]}`, exit 1 | hash is right; an empty witness list fails the witness rule |
| `vectors/empty_witnesses.json` | `gama-decision receipt verify` | `{"ok": false, "bad": [1]}`, exit 1 | signed, hash is right, `witnesses: []` — fails the witness rule only |

Notes:

- One hash rule everywhere: the receipt hash covers the envelope **without** `receipt_hash`,
  `sig` and `witnesses`. A `witnesses` field changes neither the hash nor the issuer signature.
- A signature is checked when present; a `sig` with no `public_key` is a failure, not an unsigned pass.
- `receipt verify` checks an envelope's issuer signature (Ed25519) and, when the envelope
  carries a `witnesses` field, the witness rule (at least one valid witness signature).
  `receipt witness --verify` reports the witness count separately.
- `valid.json` stays as the hash-only case so the difference between "hash matches" and
  "signature verified" stays visible.
- The Ed25519 issuer signature is over the UTF-8 bytes of the hexadecimal `receipt_hash` string, not
  over the JSON envelope.
- In `signed.json` the public key travels in the same envelope, so `ok: true` proves that the holder
  of that key signed — not that the key belongs to the issuer you expect. Trust in the key comes from
  the verifier's policy, never from the artifact (draft Section 12).

Measured 2026-12-22 with gama-decision-os 3.3.2 (PyPI):

```console
$ gama-decision receipt verify scitt/vectors/valid.json            # {"ok": true,  "checked": 1, "bad": []}   rc=0
$ gama-decision receipt verify scitt/vectors/signed.json           # {"ok": true,  "checked": 1, "bad": []}   rc=0
$ gama-decision receipt verify scitt/vectors/altered_sig.json      # {"ok": false, "checked": 1, "bad": [1]}  rc=1
$ gama-decision receipt verify scitt/vectors/tampered.json         # {"ok": false, "checked": 1, "bad": [1]}  rc=1
$ gama-decision receipt chain  scitt/vectors/chain.json            # rc=1, first_bad index 2 "chain"
$ gama-decision receipt verify scitt/vectors/unwitnessed.json      # {"ok": false, "checked": 1, "bad": [1]}  rc=1
$ gama-decision receipt verify scitt/vectors/empty_witnesses.json  # {"ok": false, "checked": 1, "bad": [1]}  rc=1
```

The chain vector is the interesting one: each envelope is internally valid, so a verifier that
checks only signatures passes both. The link between them is what breaks.

## Interop questions and answers from the draft author (2026-12-22)

1. Signed projection. The draft does not choose between exclusion list and allow-list. Agreed
   test: an allow-list, or an exclusion list where any unknown member is a failure.
2. Coverage. The draft defines no `coverage` field and no `predicateType`; keep it next to the
   observation it qualifies.
3. Witness. The draft's Section 7 uses a signed statement whose payload is the checkpoint bytes
   (algorithm, key, issuer, subject) — test against that rather than a bare hash.
