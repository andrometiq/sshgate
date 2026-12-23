//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	mcpcapability "github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// These tests run real gate binaries (the released v0.1.6 and v0.2.0 fixtures
// and a gate built from this tree) on what this tree's signer mints. A real
// binary has no test seams: it takes the host keys from /etc/ssh and its
// fallback ledger is the fixed path in /tmp.

// signerForHost is this tree's signer, and a target bound to this machine's
// host key.
type signerForHost struct {
	service *signerkit.Service
	pub     ed25519.PublicKey
	target  approvalplan.RouteSnapshot
}

func newSignerForHost(t *testing.T) signerForHost {
	t.Helper()
	fingerprints, err := hostkey.LoadHostFingerprints()
	if err != nil || len(fingerprints) == 0 {
		t.Skipf("no OpenSSH host keys to bind a signed command to: %v", err)
	}
	pub, priv := genKey(t)
	audit, err := signerkit.OpenAuditLog(filepath.Join(t.TempDir(), "approvals.log"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := signerkit.New(signerkit.Config{Signer: priv, Backend: signerkit.StubBackend{}, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close(); _ = audit.Close() })
	return signerForHost{service, pub, approvalplan.RouteSnapshot{
		ServerAlias: "srv", ResolvedHost: "127.0.0.1", ResolvedPort: 22, ResolvedUser: "ops",
		TrustedHostFingerprint: fingerprints[0], AddedAt: time.Now().UTC().Truncate(time.Second),
	}}
}

func (s signerForHost) draftOptions(t *testing.T) jobplan.DraftOptions {
	t.Helper()
	id, err := approvalplan.NewRequestID(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jobplan.DraftOptions{
		RequestID: id, Reason: "check gate generations", ClaimTokenHash: strings.Repeat("b", 64),
		SubmitNotAfter: time.Now().UTC().Add(time.Minute), Coordinator: approvalplan.CoordinatorInProcessSync, MaxOutputBytes: 4096,
	}
}

// mint freezes draft and signs its one step as the approval lifecycle does.
func (s signerForHost) mint(t *testing.T, draft approvalplan.ApprovalDraft) string {
	t.Helper()
	now := time.Now().UTC()
	plan, err := s.service.ApprovalFreezer(time.Hour).Freeze(context.Background(), draft, "local-uid:1", "", now)
	if err != nil {
		t.Fatalf("freeze the draft: %v", err)
	}
	lines, err := s.service.ApprovalMinter().Mint(context.Background(), plan, approvalplan.MintSpec{At: now, TTLs: []int{plan.CommandJob.Steps[0].SignatureTTLSeconds}})
	if err != nil || len(lines) != 1 {
		t.Fatalf("mint: %d signatures, %v", len(lines), err)
	}
	return lines[0]
}

// signWrite mints a write from a draft of this tree's clients, or from one of
// a client that predates minting at pickup.
func (s signerForHost) signWrite(t *testing.T, command string, isLegacyDraft bool) string {
	t.Helper()
	draft, err := jobplan.BuildRun(s.draftOptions(t), s.target, command, false)
	if err != nil {
		t.Fatal(err)
	}
	wantVersion := sigwire.EnvelopeV2
	if isLegacyDraft {
		draft.MintAtPickup = false
		wantVersion = sigwire.EnvelopeV1
	}
	line := s.mint(t, draft)
	requireEnvelopeVersion(t, line, wantVersion)
	return line
}

func requireEnvelopeVersion(t *testing.T, line string, want int) {
	t.Helper()
	_, payload, err := sigwire.DecodeSigned(line)
	if err != nil || payload.V != want {
		t.Fatalf("the signer minted envelope version %d (%v), want %d", payload.V, err, want)
	}
}

func treeGateBytes(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate")
	stageNativeGateBinary(t, path)
	return mustRead(t, path)
}

type installedGate struct{ dir, binary, home, account string }

// installGate puts a gate binary and its gate.pub in a directory of their own,
// for the account that newSignerForHost signs for.
func installGate(t *testing.T, binary, gatePub []byte) installedGate {
	t.Helper()
	requireFallbackLedgerUnused(t)
	dir := t.TempDir()
	seedPub(t, dir, gatePub, 0o644)
	path := filepath.Join(dir, "gate")
	mustWrite(t, path, string(binary), 0o755)
	return installedGate{dir, path, t.TempDir(), "ops"}
}

// requireFallbackLedgerUnused fails t if it leaves a fallback ledger in /tmp
// where there was none.
func requireFallbackLedgerUnused(t *testing.T) {
	t.Helper()
	path := fmt.Sprintf("/tmp/.sshgate-ledger-%d", os.Getuid())
	if exists(path) {
		return
	}
	t.Cleanup(func() {
		if exists(path) {
			t.Errorf("a gate created the fallback ledger %s although its home ledger was usable", path)
		}
	})
}

// run starts the gate as sshd does: no arguments, the client's line in the
// environment.
func (g installedGate) run(t *testing.T, line string, stdin []byte) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, g.binary)
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.home, "LOGNAME=" + g.account, "SSH_ORIGINAL_COMMAND=" + line}
	command.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	command.Stdout, command.Stderr = &out, &errOut
	err := command.Run()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		t.Fatalf("gate did not exit by itself: %v (stderr %q)", err, errOut.String())
	}
	return command.ProcessState.ExitCode(), out.String(), errOut.String()
}

// requireWritten checks how often `echo ran >> path` ran.
func requireWritten(t *testing.T, path string, times int) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if string(got) != strings.Repeat("ran\n", times) {
		t.Fatalf("the signed write left %q, want it run %d times", got, times)
	}
}

type gateRelease struct {
	name   string
	binary []byte
}

func oldGates(t *testing.T) []gateRelease {
	t.Helper()
	return []gateRelease{
		{legacyGateVersion(t), readVerifiedLegacyGateBytes(t)},
		{v020GateVersion, readVerifiedV020GateBytes(t)},
	}
}

func legacyGateVersion(t *testing.T) string {
	t.Helper()
	meta, _ := loadLegacyGateMetadata(t)
	return meta.Version
}

func TestOldGatesRefuseV2EnvelopesWithoutRunningThem(t *testing.T) {
	signer := newSignerForHost(t)
	for _, old := range oldGates(t) {
		t.Run(old.name, func(t *testing.T) {
			gate := installGate(t, old.binary, signer.pub)
			written := filepath.Join(gate.dir, "written")
			command := "echo ran >> " + written

			code, stdout, stderr := gate.run(t, signer.signWrite(t, command, false), nil)
			want := `gate: bad signed-command format: unmarshal payload: json: unknown field "v"` + "\n"
			if code != 65 || stdout != "" || stderr != want {
				t.Errorf("v2 envelope: exit %d stdout %q stderr %q; want 65 and %q", code, stdout, stderr, want)
			}
			requireWritten(t, written, 0)

			// The same command in a v1 envelope runs, so only the envelope was refused.
			if code, _, stderr := gate.run(t, signer.signWrite(t, command, true), nil); code != 0 {
				t.Errorf("v1 envelope: exit %d stderr %q; want 0", code, stderr)
			}
			requireWritten(t, written, 1)
		})
	}
}

// The signer's update envelope must work on every gate generation, or an old
// gate could not be updated over its own channel.
func TestOldGatesAcceptTheSignersUpdateEnvelope(t *testing.T) {
	signer := newSignerForHost(t)
	tree := treeGateBytes(t)
	for _, old := range oldGates(t) {
		t.Run(old.name, func(t *testing.T) {
			gate := installGate(t, old.binary, signer.pub)
			approved := fmt.Sprintf("%x", sha256.Sum256(tree))
			draft, err := jobplan.BuildUpdate(signer.draftOptions(t), signer.target, approved,
				approvalplan.TrustedDisplay{StagedBasename: "gate", StagedVersion: "dev", RunningVersion: old.name, Size: int64(len(tree))})
			if err != nil {
				t.Fatal(err)
			}
			line := signer.mint(t, draft)
			requireEnvelopeVersion(t, line, sigwire.EnvelopeV1)

			// Another binary than the approved one: the hash is the only complaint.
			code, stdout, stderr := gate.run(t, line, old.binary)
			want := fmt.Sprintf("gate: update: binary hash mismatch — refusing (approved %s, got %x)\n", approved, sha256.Sum256(old.binary))
			if code != 65 || stdout != "" || stderr != want {
				t.Fatalf("wrong binary: exit %d stdout %q stderr %q; want 65 and %q", code, stdout, stderr, want)
			}
			if !bytes.Equal(mustRead(t, gate.binary), old.binary) {
				t.Fatal("the refused update changed the installed gate")
			}

			code, stdout, stderr = gate.run(t, line, tree)
			if code != 0 || !strings.HasPrefix(stdout, "SSHGATE_UPDATED sha256="+approved+" ") {
				t.Fatalf("approved binary: exit %d stdout %q stderr %q", code, stdout, stderr)
			}

			// The updated gate takes this tree's envelopes with the key it already had.
			if _, stdout, _ := gate.run(t, "SSHGATE_JAIL", nil); !strings.Contains(stdout, `"sig_v2":true`) {
				t.Errorf("SSHGATE_JAIL after the update = %q, want sig_v2 true", stdout)
			}
			written := filepath.Join(gate.dir, "written")
			if code, _, stderr := gate.run(t, signer.signWrite(t, "echo ran >> "+written, false), nil); code != 0 {
				t.Errorf("v2 envelope after the update: exit %d stderr %q", code, stderr)
			}
			requireWritten(t, written, 1)
			if used := ledgerRecords(t, gate.dir); used != 1 {
				t.Errorf("the home ledger holds %d records, want 1", used)
			}
		})
	}
}

// The client refuses a write to an old gate before asking a human. It knows the
// gate from this answer, read here by the client's own parser.
func TestOldGateProbesDoNotOfferV2Signatures(t *testing.T) {
	pub, _ := genKey(t)
	for _, release := range append(oldGates(t), gateRelease{"this tree", treeGateBytes(t)}) {
		t.Run(release.name, func(t *testing.T) {
			code, stdout, stderr := installGate(t, release.binary, pub).run(t, "SSHGATE_JAIL", nil)
			offersV2, _, answered := mcpcapability.ParseSigV2([]byte(stdout))
			if code != 0 || !answered || offersV2 != (release.name == "this tree") {
				t.Errorf("exit %d stdout %q stderr %q: answered %v, sig_v2 %v", code, stdout, stderr, answered, offersV2)
			}
		})
	}
}

func TestOldGateRefusesReadsOnAVersionedKeySet(t *testing.T) {
	keys := keysetDocument(t, 1, keyOf(newSigner(t), "sign"))
	legacyKey, _ := genKey(t)
	v020, tree := readVerifiedV020GateBytes(t), treeGateBytes(t)
	for _, host := range []struct {
		name            string
		binary, gatePub []byte
		canRead         bool
	}{
		{"v0.2.0 on a key set", v020, keys, false},
		{"v0.2.0 on a legacy key", v020, legacyKey, true},
		{"this tree on a key set", tree, keys, true},
	} {
		t.Run(host.name, func(t *testing.T) {
			gate := installGate(t, host.binary, host.gatePub)
			target := filepath.Join(gate.dir, "target")
			mustWrite(t, target, "contents\n", 0o644)
			code, stdout, stderr := gate.run(t, "cat "+target, nil)
			if host.canRead {
				if code != 0 || stdout != "contents\n" {
					t.Fatalf("exit %d stdout %q stderr %q; want the file", code, stdout, stderr)
				}
				return
			}
			want := "gate: load pubkey: pubkey is neither PEM nor a 32-byte raw Ed25519 key\n"
			if code != 70 || stdout != "" || stderr != want {
				t.Fatalf("exit %d stdout %q stderr %q; want 70 and %q", code, stdout, stderr, want)
			}
		})
	}
}

func TestLegacyDraftsRunOnOldAndNewGates(t *testing.T) {
	signer := newSignerForHost(t)
	for _, release := range append(oldGates(t), gateRelease{"this tree", treeGateBytes(t)}) {
		t.Run(release.name, func(t *testing.T) {
			gate := installGate(t, release.binary, signer.pub)
			written := filepath.Join(gate.dir, "written")
			line := signer.signWrite(t, "echo ran >> "+written, true)
			if code, _, stderr := gate.run(t, line, nil); code != 0 {
				t.Fatalf("exit %d stderr %q", code, stderr)
			}
			requireWritten(t, written, 1)
			if release.name != "this tree" {
				return
			}
			// A gate with a ledger makes these signatures single-use too.
			if code, stdout, stderr := gate.run(t, line, nil); code != 65 || stdout != "" || stderr != "gate: signature already used\n" {
				t.Errorf("replay: exit %d stdout %q stderr %q", code, stdout, stderr)
			}
			requireWritten(t, written, 1)
			if used := ledgerRecords(t, gate.dir); used != 1 {
				t.Errorf("the home ledger holds %d records, want 1", used)
			}
		})
	}
}
