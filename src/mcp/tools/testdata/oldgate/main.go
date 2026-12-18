//go:build linux

// oldgate is a minimal pre-P4.2 gate test fixture matching v0.1.6 (01d6d8d):
//   - no SSHGATE_READ1 envelope handling (classified as unsigned write -> exit 77)
//   - strict v1 SigPayload JSON decoding without Net (Net=true -> exit 65 unknown field "net")
//   - SSHGATE_JAIL returns net_grants=false (v0.1.6) or exits 77 (pre-P2.2)
//   - unsigned KindRead commands execute normally
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type v1SigPayload struct {
	Cmd    string `json:"cmd"`
	TS     int64  `json:"ts"`
	Exp    int64  `json:"exp"`
	Nonce  string `json:"nonce"`
	Host   string `json:"host,omitempty"`
	Reveal bool   `json:"reveal,omitempty"`
}

func main() {
	os.Exit(run())
}

func run() int {
	raw := os.Getenv("SSH_ORIGINAL_COMMAND")
	if raw == "" {
		fmt.Println("SSHGATE_OK")
		return 0
	}
	dir := os.Getenv("SSHGATE_OLDGATE_DIR")
	jailMode := os.Getenv("SSHGATE_OLDGATE_JAIL_MODE")
	if raw == "SSHGATE_JAIL" && jailMode != "pre_p22" {
		fmt.Println(`{"v":1,"profile":"ro-v1","enforcement":"kernel","pinned":false,"net":false,"landlock_abi":1,"label":"classifier-only (jail available; pin to claim)","net_grants":false,"reason":"","unmet":[],"accept_fs":[],"core_pattern":"core"}`)
		return 0
	}
	pub, err := gate.LoadPubKey(filepath.Join(dir, "gate.pub"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "gate: load pubkey: %v\n", err)
		return 70
	}
	signed := sigwire.IsSigned(raw)
	if pub == nil {
		if signed {
			fmt.Fprintln(os.Stderr, "gate: no signing key configured; signed commands cannot be verified")
			return 77
		}
		if classify.Classify(raw) == classify.KindRead {
			return runShell(raw)
		}
		fmt.Fprintln(os.Stderr, "gate: no signing key configured (read-only install — re-run /sshgate:setup to add a signer)")
		return 77
	}
	if signed {
		inner, err := verifyV1(raw, pub, strings.Split(os.Getenv("SSHGATE_OLDGATE_HOSTFPS"), ","))
		if err != nil {
			fmt.Fprintf(os.Stderr, "gate: %v\n", err)
			return 65
		}
		return runShell(inner)
	}
	if classify.Classify(raw) == classify.KindRead {
		return runShell(raw)
	}
	fmt.Fprintln(os.Stderr, "gate: write commands require a SSHGATE_SIG prefix")
	return 77
}

func verifyV1(line string, pub ed25519.PublicKey, hostFPs []string) (string, error) {
	rest := strings.TrimPrefix(line, "SSHGATE_SIG:")
	sigB64, after, ok := strings.Cut(rest, ":")
	if !ok {
		return "", fmt.Errorf("bad format")
	}
	payloadB64, _, _ := strings.Cut(after, " ")
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("bad signature encoding")
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", fmt.Errorf("bad payload encoding")
	}
	dec := json.NewDecoder(bytes.NewReader(rawPayload))
	dec.DisallowUnknownFields()
	var p v1SigPayload
	if err := dec.Decode(&p); err != nil {
		return "", fmt.Errorf("bad format: %v", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return "", fmt.Errorf("trailing payload data")
	}
	if p.Cmd == "" {
		return "", fmt.Errorf("invalid payload")
	}
	signedBytes, err := json.Marshal(p)
	if err != nil || !ed25519.Verify(pub, signedBytes, sig) {
		return "", fmt.Errorf("bad signature")
	}
	now := time.Now().Unix()
	if p.TS <= 0 || p.Exp <= p.TS || now >= p.Exp {
		return "", fmt.Errorf("expired signature")
	}
	if p.Exp-p.TS > int64(sigwire.MaxSigValidity/time.Second) {
		return "", fmt.Errorf("validity too long")
	}
	matched := false
	for _, fp := range hostFPs {
		if fp != "" && fp == p.Host {
			matched = true
			break
		}
	}
	if !matched {
		return "", fmt.Errorf("host mismatch")
	}
	return p.Cmd, nil
}

func runShell(cmd string) int {
	c := exec.Command("/bin/sh", "-c", cmd)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}
