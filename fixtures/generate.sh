#!/usr/bin/env bash
# Fixtures are signed by OpenSSH, not by our code: if our code has a bug, the fixtures
# still describe the standard.
set -eu
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
ssh-keygen -t ed25519 -N "" -f "$DIR/k" -q

sign() { # payload namespace out
  printf '%s' "$1" >"$DIR/payload"
  ssh-keygen -Y sign -f "$DIR/k" -n "$2" "$DIR/payload" >/dev/null
  cp "$DIR/payload.sig" "$3"
}

sign '{"decision":"allow","amount":100}' mandate "$DIR/valid.sig"
sign '{"decision":"deny","amount":100}' other "$DIR/other-ns.sig"

python3 - "$DIR" <<'PY'
import json, sys, pathlib, base64, struct
d = pathlib.Path(sys.argv[1])
pub_line = (d / "k.pub").read_text().strip().split()
blob = base64.b64decode(pub_line[1])
i = 0
def s():
    global i
    n = struct.unpack(">I", blob[i:i+4])[0]; i += 4
    v = blob[i:i+n]; i += n
    return v
s()  # key type
pubkey_hex = s().hex()
sig = (d / "valid.sig").read_text()
other = (d / "other-ns.sig").read_text()
fixtures = [
    {"name": "valid", "payload": '{"decision":"allow","amount":100}', "sshsig": sig,
     "namespace": "mandate", "pubkey": pubkey_hex, "expect": "valid"},
    {"name": "tampered-payload", "payload": '{"decision":"allow","amount":999}',
     "sshsig": sig, "namespace": "mandate", "pubkey": pubkey_hex, "expect": "invalid"},
    {"name": "wrong-namespace", "payload": '{"decision":"deny","amount":100}',
     "sshsig": other, "namespace": "mandate", "pubkey": pubkey_hex, "expect": "invalid"},
    {"name": "empty-payload", "payload": "", "sshsig": sig,
     "namespace": "mandate", "pubkey": pubkey_hex, "expect": "invalid"},
]
out = pathlib.Path(__file__).resolve().parent / "sshsig_fixtures.json"
out.write_text(json.dumps(fixtures, indent=1))
print("wrote", out, len(fixtures), "fixtures")
PY
