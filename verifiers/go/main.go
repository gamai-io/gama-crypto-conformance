// Independent SSHSIG verifier: parses the blob and verifies Ed25519 from the spec.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"os"
	"strings"
)

type fixture struct {
	Name      string `json:"name"`
	Payload   string `json:"payload"`
	SSHSig    string `json:"sshsig"`
	Namespace string `json:"namespace"`
	Expect    string `json:"expect"`
}

type reader struct {
	b []byte
	i int
}

func (r *reader) u32() (uint32, bool) {
	if r.i+4 > len(r.b) {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b[r.i:])
	r.i += 4
	return v, true
}

func (r *reader) str() ([]byte, bool) {
	n, ok := r.u32()
	if !ok || r.i+int(n) > len(r.b) {
		return nil, false
	}
	s := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return s, true
}

func armorBytes(armored string) ([]byte, error) {
	lines := strings.Split(strings.TrimSpace(armored), "\n")
	var b64 strings.Builder
	in := false
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "-----BEGIN SSH SIGNATURE-----"):
			in = true
		case strings.HasPrefix(line, "-----END SSH SIGNATURE-----"):
			in = false
		case in:
			b64.WriteString(strings.TrimSpace(line))
		}
	}
	return base64.StdEncoding.DecodeString(b64.String())
}

func verify(f fixture) (bool, error) {
	blob, err := armorBytes(f.SSHSig)
	if err != nil {
		return false, err
	}
	if len(blob) < 6 || string(blob[:6]) != "SSHSIG" {
		return false, fmt.Errorf("bad magic")
	}
	r := &reader{b: blob, i: 6}
	ver, ok := r.u32()
	if !ok || ver != 1 {
		return false, fmt.Errorf("bad version")
	}
	keyBlob, ok := r.str()
	if !ok {
		return false, fmt.Errorf("key blob")
	}
	ns, ok := r.str()
	if !ok {
		return false, fmt.Errorf("namespace")
	}
	reserved, ok := r.str()
	if !ok {
		return false, fmt.Errorf("reserved")
	}
	hashAlg, ok := r.str()
	if !ok {
		return false, fmt.Errorf("hash alg")
	}
	sigBlob, ok := r.str()
	if !ok {
		return false, fmt.Errorf("signature")
	}
	if string(ns) != f.Namespace {
		return false, fmt.Errorf("namespace mismatch")
	}

	kr := &reader{b: keyBlob}
	keyType, ok := kr.str()
	if !ok || string(keyType) != "ssh-ed25519" {
		return false, fmt.Errorf("unsupported key type")
	}
	pub, ok := kr.str()
	if !ok || len(pub) != ed25519.PublicKeySize {
		return false, fmt.Errorf("bad public key")
	}

	sr := &reader{b: sigBlob}
	sigType, ok := sr.str()
	if !ok || string(sigType) != "ssh-ed25519" {
		return false, fmt.Errorf("unsupported signature type")
	}
	sig, ok := sr.str()
	if !ok || len(sig) != ed25519.SignatureSize {
		return false, fmt.Errorf("bad signature size")
	}

	var h hash.Hash
	switch string(hashAlg) {
	case "sha256":
		h = sha256.New()
	case "sha512":
		h = sha512.New()
	default:
		return false, fmt.Errorf("unsupported hash")
	}
	h.Write([]byte(f.Payload))
	digest := h.Sum(nil)

	var signed []byte
	signed = append(signed, []byte("SSHSIG")...)
	for _, part := range [][]byte{ns, reserved, hashAlg, digest} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(part)))
		signed = append(signed, l[:]...)
		signed = append(signed, part...)
	}
	return ed25519.Verify(ed25519.PublicKey(pub), signed, sig), nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println(`{"ok":false,"err":"usage: verify <fixtures.json>"}`)
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Printf("{\"ok\":false,\"err\":%q}\n", err.Error())
		os.Exit(2)
	}
	var fixtures []fixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		fmt.Printf("{\"ok\":false,\"err\":%q}\n", err.Error())
		os.Exit(2)
	}
	passed, failed := 0, 0
	var failures []string
	for _, f := range fixtures {
		got, err := verify(f)
		want := f.Expect == "valid"
		if err != nil {
			got = false
		}
		if got == want {
			passed++
		} else {
			failed++
			failures = append(failures, f.Name)
		}
	}
	out := map[string]any{"total": len(fixtures), "passed": passed, "failed": failed, "failures": failures}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	if failed > 0 {
		os.Exit(1)
	}
}
