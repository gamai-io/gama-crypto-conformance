# Cryptographic design

Scope: the signing and verification used by `gama-mandate` (grants, receipts) and
`gama-decision-os` (decision receipts, witness countersignatures). This document states what
is signed, with which algorithms, in which order, and what is knowingly not covered.

## Primitives

| purpose | algorithm | library | notes |
|---|---|---|---|
| signature (default) | Ed25519 | OpenSSH (`ssh-keygen -Y sign`) or `cryptography` | SSHSIG blob for mandates |
| signature (post-quantum) | ML-DSA-65 (FIPS 204) | `cryptography >= 45` (`mldsa`) | hybrid with Ed25519 over the same bytes |
| canonicalisation | RFC 8785 JCS | `mandate.core.jcs`, checked against reference test data | numbers follow ECMAScript `Number#toString` |
| hashing | SHA-256 | `hashlib` | chain link is `sha256(prev || canonical_case || verdict)` |
| MAC (receipt envelope) | HMAC-SHA256 | `hmac` | only when `GAMA_RECEIPT_KEY` is set |
| witness signature | Ed25519, optionally ML-DSA-65 | `cryptography` | signs the envelope hash, never the content |

No primitive is implemented here. There is no custom cipher, KDF, or nonce scheme.

## What exactly is signed

**Mandate grant/receipt**: JCS of the object with a fixed exclusion list (`signature`,
`signature_pq`, `signer`, `signer_backend`, `signer_command`, `ledger_head`, `prev`). The
signature covers the exclusion-free projection; the verifier recomputes the same projection
before checking. A field added later is signed automatically because the exclusion list is
explicit, not a whitelist.

**SSHSIG**: signed bytes are
`"SSHSIG" || len(namespace) || namespace || len(reserved) || reserved || len(hash_alg) || hash_alg || len(H(message)) || H(message)`.
The namespace is inside the signature, so a signature made for one purpose cannot be replayed
as another.

**Decision receipt**: `receipt_hash = sha256(canonical(receipt without receipt_hash, sig,
witnesses))`. `bound_hash = sha256(decision_hash : policy_hash [: judgment])`. Witnesses sign
`receipt_hash`, so adding a witness never changes what the producer signed.

**Policy**: Ed25519 over the canonical policy body (`version`, `default`, rules with `id`,
`decision`, `reason`, `match`). The sidecar carries `policy_hash`, public key and key id; a
policy whose signature fails is not loaded.

## Verification order (fail closed)

1. parse and canonicalise; any parse error is a rejection, never a skip
2. check the signature over the canonical bytes (Ed25519, then ML-DSA when `require` demands it)
3. check the embedded key against `allowed_signers` (principal + `namespaces="mandate"`)
4. check the fingerprint against `revoked_signers`
5. check validity window (`not_after`) and the grant nonce/replay state
6. only then return "valid"

A missing input at any step returns invalid. There is no code path where absence of a
signature yields success.

## Key lifecycle

- approver key is expected off-host (FIDO `sk-` key, PIV, or a separate signing service)
- `mandate doctor` fails `key separation` when an approver private key is found on the host
- revocation is a fingerprint list checked at verification, not at issuance
- rotation: add the new key to `allowed_signers`, keep the old one until its receipts expire,
  then revoke; old receipts remain verifiable until revoked, which is the intended trade-off

## Post-quantum migration

`mandate.pq` signs the same bytes with Ed25519 and ML-DSA-65. Verification takes a policy:
`either` (migration), `both` (PQ keys distributed), `pq` (Ed25519-only refused). The hybrid
composition is **not yet standardised** (IETF LAMPS composite drafts are in progress); it is a
migration mechanism, not a claim of a final construction.

## Known limitations

- **Not formally verified.** No machine-checked proof of the protocol; only test vectors and
  differential testing between implementations.
- **No side-channel analysis.** Comparisons use `hmac.compare_digest`, but timing on parsing
  and on error paths has not been measured.
- **Observer trust.** A receipt proves what was recorded. If the recorder lies and is the only
  observer, the signature is valid and the claim is still false; `coverage` says which case
  applies (`enforced`, `observed`, `self_reported`).
- **Key custody is outside the cryptography.** Revocation bounds damage; it does not undo a
  transfer that already happened.
- **ML-DSA randomness.** Signatures are randomised; fixtures must carry the signature rather
  than regenerate it.

## What a reviewer should attack

1. The exclusion list: can a field be added that changes meaning but not the signature?
2. The namespace binding: can an SSHSIG for namespace A be accepted as B?
3. JCS edge cases: `-0`, `1e30`, lone surrogates, UTF-16 key ordering.
4. The hybrid `require` policy: can a downgrade force `either` when `both` was intended?
5. Witness set: can a witness be removed without invalidating `receipt_hash`?
6. `bound_hash`: can a different judgment produce the same bound hash?
