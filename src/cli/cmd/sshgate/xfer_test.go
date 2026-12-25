package main

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// These tests drive the human-only transfer CLI verbs with the registerXferKey /
// xferKeysOnHost seams faked, so no real signer socket or SSH dial is touched. A
// temp config root ($XDG_CONFIG_HOME/sshgate) holds a seeded servers.json.

// seedConfigRoot points $XDG_CONFIG_HOME at a temp dir and writes a servers.json
// with the given entries. Returns the config root.
func seedConfigRoot(t *testing.T, entries map[string]registry.Entry) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	root := filepath.Join(base, "sshgate")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	reg, err := registry.New(filepath.Join(root, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	for alias, e := range entries {
		if err := reg.Add(alias, e); err != nil {
			t.Fatalf("seed %s: %v", alias, err)
		}
	}
	return root
}

// freshXferLines returns a valid (box, id) canonical PublicText pair.
func freshXferLines(t *testing.T) (boxLine, idLine string) {
	t.Helper()
	bk, err := xfer.GenerateBoxKey()
	if err != nil {
		t.Fatal(err)
	}
	ik, err := xfer.GenerateIDKey()
	if err != nil {
		t.Fatal(err)
	}
	return bk.PublicText(), ik.PublicText()
}

// installFakeRegister swaps the registerXferKey seam and records the last call.
func installFakeRegister(t *testing.T, retErr error) *capturedRegister {
	t.Helper()
	cap := &capturedRegister{}
	orig := registerXferKey
	t.Cleanup(func() { registerXferKey = orig })
	installFakePlan(t, func(alias, login string) (tools.XferRoute, error) {
		return tools.XferRoute{Account: cmp.Or(login, "u"), Label: alias}, nil
	})
	registerXferKey = func(_ context.Context, sockPath, reqID string, req sign.RegisterXferKeyReq) error {
		cap.called++
		cap.sockPath = sockPath
		cap.reqID = reqID
		cap.req = req
		return retErr
	}
	return cap
}

// installFakePlan is what the signer says about its list.
func installFakePlan(t *testing.T, plan func(alias, login string) (tools.XferRoute, error)) {
	t.Helper()
	orig := planXferKeysFn
	t.Cleanup(func() { planXferKeysFn = orig })
	planXferKeysFn = func(_ context.Context, ceremony tools.ServersCeremony, alias, login string) (tools.XferRoute, error) {
		if ceremony.Lookup == nil || ceremony.Runner.Servers == nil {
			t.Errorf("the plan can't ask the signer: %+v", ceremony)
		}
		return plan(alias, login)
	}
}

// installFakeRotate makes the host's gate give these keys, to the account that
// the command logs in as.
func installFakeRotate(t *testing.T, box, id string) (rotated *int) {
	t.Helper()
	orig := rotateXferKeysFn
	t.Cleanup(func() { rotateXferKeysFn = orig })
	rotated = new(int)
	rotateXferKeysFn = func(_ context.Context, _ tools.ProvisionConfig, in tools.RotateInput) (tools.RotateOutput, error) {
		*rotated++
		return tools.RotateOutput{Fingerprint: "SHA256:prodfp", Account: cmp.Or(in.User, "u"), XferBoxPub: box, XferIDPub: id}, nil
	}
	return rotated
}

type capturedRegister struct {
	called   int
	sockPath string
	reqID    string
	req      sign.RegisterXferKeyReq
}

// TestXferRegister_HappyPath: alias→fp lookup, valid lines, the seam is called
// with the fp from servers.json and label defaulting to the alias.
func TestXferRegister_HappyPath(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	cap := installFakeRegister(t, nil)

	code := run([]string{"xfer-register", "prod", "--box-pub", box, "--id-pub", id})
	if code != 0 {
		t.Fatalf("run = %d; want 0", code)
	}
	if cap.called != 1 {
		t.Fatalf("register seam called %d times; want 1", cap.called)
	}
	if cap.req.HostFP != "SHA256:prodfp" {
		t.Errorf("registered under fp %q; want the servers.json fingerprint", cap.req.HostFP)
	}
	if cap.req.Account != "u" {
		t.Errorf("account = %q; want that of servers.json", cap.req.Account)
	}
	if cap.req.Label != "prod" {
		t.Errorf("label = %q; want the alias default", cap.req.Label)
	}
	if cap.req.BoxPub != box || cap.req.IDPub != id {
		t.Error("box/id lines not passed through to the signer verbatim")
	}
}

// TestXferRegister_Tier1Rejected: a read-only alias is refused before any dial.
func TestXferRegister_Tier1Rejected(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"edge": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:edgefp", ReadOnly: true},
	})
	box, id := freshXferLines(t)
	cap := installFakeRegister(t, nil)

	code := run([]string{"xfer-register", "edge", "--box-pub", box, "--id-pub", id})
	if code == 0 {
		t.Fatal("run = 0; want non-zero for a Tier-1 alias")
	}
	if cap.called != 0 {
		t.Error("register seam was called for a Tier-1 alias; must be refused before dialing")
	}
}

// TestXferRegister_MalformedBoxRejectedBeforeDial: a bad --box-pub line never
// spends a human tap.
func TestXferRegister_MalformedBoxRejectedBeforeDial(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	_, id := freshXferLines(t)
	cap := installFakeRegister(t, nil)

	code := run([]string{"xfer-register", "prod", "--box-pub", "not-a-valid-line", "--id-pub", id})
	if code != 2 {
		t.Fatalf("run = %d; want 2 (usage/validation error)", code)
	}
	if cap.called != 0 {
		t.Error("register seam called despite a malformed box line")
	}
}

// TestXferRegister_OverLongLabelRejected: a >64-byte label is rejected CLI-side
// before dialing.
func TestXferRegister_OverLongLabelRejected(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	cap := installFakeRegister(t, nil)
	longLabel := strings.Repeat("x", 65)

	code := run([]string{"xfer-register", "prod", "--box-pub", box, "--id-pub", id, "--label", longLabel})
	if code != 2 {
		t.Fatalf("run = %d; want 2 (label too long)", code)
	}
	if cap.called != 0 {
		t.Error("register seam called despite an over-long label")
	}
}

// TestXferRegister_UnknownAlias: an alias not in servers.json is an error.
func TestXferRegister_UnknownAlias(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{})
	box, id := freshXferLines(t)
	installFakeRegister(t, nil)
	code := run([]string{"xfer-register", "ghost", "--box-pub", box, "--id-pub", id})
	if code == 0 {
		t.Fatal("run = 0; want non-zero for an unknown alias")
	}
}

// TestXferRegister_DeniedReported: a denied verdict surfaces a non-zero exit and
// does NOT claim success.
func TestXferRegister_DeniedReported(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	installFakeRegister(t, sign.ErrDenied)
	code := run([]string{"xfer-register", "prod", "--box-pub", box, "--id-pub", id})
	if code == 0 {
		t.Fatal("run = 0; want non-zero when registration is denied")
	}
}

// TestXferStatus_RendersTierAndFingerprint: xfer-status lists each server's tier
// + fingerprint without touching the signer. The host probe is faked so no real
// dial happens; the Tier-1 server is reported n/a and never probed.
func TestXferStatus_RendersTierAndFingerprint(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
		"edge": {Host: "h2", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:edgefp", ReadOnly: true},
	})
	origProbe := xferKeysOnHost
	t.Cleanup(func() { xferKeysOnHost = origProbe })
	var probedTier1 bool
	xferKeysOnHost = func(_ context.Context, phased jobplan.PhasedRunner, server registry.Entry) (bool, bool) {
		if server.Host == "h2" {
			probedTier1 = true
		}
		return true, true
	}

	out := captureStdout(t, func() {
		if code := run([]string{"xfer-status"}); code != 0 {
			t.Fatalf("run = %d; want 0", code)
		}
	})
	if probedTier1 {
		t.Error("xfer-status probed a Tier-1 server for keys; it must not")
	}
	if !strings.Contains(out, "prod") || !strings.Contains(out, "SHA256:prodfp") {
		t.Errorf("status output missing tier-2 row:\n%s", out)
	}
	if !strings.Contains(out, "tier-1") || !strings.Contains(out, "SHA256:edgefp") {
		t.Errorf("status output missing tier-1 row:\n%s", out)
	}
	if !strings.Contains(out, "yes") {
		t.Errorf("status output missing keys-on-host=yes for the probed tier-2 server:\n%s", out)
	}
}

// A refused read says nothing about the keys. The question goes over the client
// that asks the signer for leases.
func TestXferStatus_UnknownWhenRefused(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"}})
	probe := xferKeysOnHost
	t.Cleanup(func() { xferKeysOnHost = probe })
	xferKeysOnHost = func(_ context.Context, phased jobplan.PhasedRunner, _ registry.Entry) (bool, bool) {
		if client, ok := phased.(*ssh.Client); !ok || client.Lease == nil {
			t.Errorf("asked over %+v", phased)
		}
		return false, false
	}
	out := captureStdout(t, func() { run([]string{"xfer-status", "prod"}) })
	if !regexp.MustCompile(`(?m)^prod +tier-2 +unknown +SHA256:prodfp$`).MatchString(out) {
		t.Errorf("printed:\n%s", out)
	}
}

// captureStdout swaps os.Stdout for a pipe, runs fn, and returns everything
// written (the CLI writes its status table to stdout).
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan struct{})
	var sb strings.Builder
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				sb.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
		close(done)
	}()
	fn()
	_ = w.Close()
	<-done
	os.Stdout = orig
	_ = r.Close()
	return sb.String()
}

// captureStderr is captureStdout for what goes to stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	stdout, stderr := os.Stdout, os.Stderr
	defer func() { os.Stderr = stderr }()
	return captureStdout(t, func() {
		os.Stderr, os.Stdout = os.Stdout, stdout
		fn()
		os.Stdout, os.Stderr = os.Stderr, stderr
	})
}

// A server can leave the signer's list between the question and the keys: the
// person reads the signer's sentence, and after a rotation the command that is
// left.
func TestXferNotEnrolled(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	refusal := &approvalplan.Refusal{Name: approvalplan.RefusalNotEnrolled, Text: "prod is not on the signer's list."}
	installFakeRegister(t, refusal)

	code := 0
	text := captureStderr(t, func() {
		code = run([]string{"xfer-register", "prod", "--box-pub", box, "--id-pub", id})
	})
	if want := "sshgate xfer-register: " + refusal.Text + "\n"; code != 1 || text != want {
		t.Errorf("xfer-register: exit %d, %q; want 1, %q", code, text, want)
	}

	installFakeRotate(t, box, id)
	for command, finish := range map[string]string{
		"xfer-rotate prod": "xfer-register prod --box-pub '" + box + "' --id-pub '" + id + "'",
		// xfer-register would send the account of servers.json, whose gate has other keys.
		"xfer-rotate prod root@h": "xfer-rotate prod root@h",
	} {
		text = captureStderr(t, func() { code = run(strings.Fields(command)) })
		want := "sshgate xfer-rotate: keys rotated on host but registration NOT completed (" + refusal.Text + ").\n" +
			"To finish, run:\n  sshgate " + finish + "\n"
		if code != 1 || text != want {
			t.Errorf("%s: exit %d\n%s\nwant 1\n%s", command, code, text, want)
		}
	}
}

// The finishing command registers the keys for the account whose gate has them:
// under the name of that account, if servers.json has one.
func TestXferRotateFinish(t *testing.T) {
	now := time.Now()
	seedConfigRoot(t, map[string]registry.Entry{
		"prod":      {Host: "h", Port: 22, User: "u", AddedAt: now, Fingerprint: "SHA256:prodfp"},
		"prod-root": {Host: "h", Port: 22, User: "root", AddedAt: now, Fingerprint: "SHA256:prodfp"},
		"other":     {Host: "o", Port: 22, User: "ops", AddedAt: now, Fingerprint: "SHA256:otherfp"},
		"reader":    {Host: "h", Port: 22, User: "ro", AddedAt: now, Fingerprint: "SHA256:prodfp", ReadOnly: true},
	})
	box, id := freshXferLines(t)
	installFakeRegister(t, sign.ErrDenied)
	installFakeRotate(t, box, id)
	for command, finish := range map[string]string{
		"xfer-rotate prod":        "xfer-register prod --box-pub '",
		"xfer-rotate prod root@h": "xfer-register prod-root --box-pub '",
		"xfer-rotate prod ops@h":  "xfer-rotate prod ops@h\n",
		"xfer-rotate prod ro@h":   "xfer-rotate prod ro@h\n",
	} {
		if text := captureStderr(t, func() { run(strings.Fields(command)) }); !strings.Contains(text, "To finish, run:\n  sshgate "+finish) {
			t.Errorf("%s:\n%s", command, text)
		}
	}
	// A card without an answer can still be approved.
	installFakePlan(t, func(string, string) (tools.XferRoute, error) {
		return tools.XferRoute{Account: "u", Enroll: func(context.Context, string, string) bool { return false }}, nil
	})
	text := captureStderr(t, func() { run([]string{"xfer-rotate", "prod"}) })
	if !strings.Contains(text, "(the signer has saved no enrollment card with them).\nUnless somebody still approves that card, run:\n  sshgate xfer-register prod ") {
		t.Errorf("without an answer:\n%s", text)
	}
}

// The signer uses its list's name, so the command doesn't claim another.
func TestXferRegisterLabel(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	asked := installFakeRegister(t, nil)
	const unused = "--label is not used"
	register := func() string {
		return captureStdout(t, func() { run([]string{"xfer-register", "prod", "--box-pub", box, "--id-pub", id, "--label", "mine"}) })
	}
	if out := register(); asked.req.Label != "mine" || strings.Contains(out, unused) || !strings.Contains(out, `registered (label "mine")`) {
		t.Errorf("not listed: label %q sent\n%s", asked.req.Label, out)
	}
	installFakePlan(t, func(string, string) (tools.XferRoute, error) {
		return tools.XferRoute{Account: "u", Label: "prod", Listed: "production"}, nil
	})
	if out := register(); asked.req.Label != "prod" || !strings.Contains(out, unused) || !strings.Contains(out, `registered (label "production")`) {
		t.Errorf("listed: label %q sent\n%s", asked.req.Label, out)
	}
	installFakePlan(t, func(string, string) (tools.XferRoute, error) {
		return tools.XferRoute{Account: "u", Label: "prod", Enroll: func(context.Context, string, string) bool { return true }}, nil
	})
	if out := register(); !strings.Contains(out, unused) || !strings.Contains(out, "registered with the enrollment") {
		t.Errorf("with a card:\n%s", out)
	}
}

// The keys belong to the gate of the account that the command logged in as,
// whatever servers.json says.
func TestXferRotateSendsLoginAccount(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	marked := false
	for command, want := range map[string]sign.RegisterXferKeyReq{
		"xfer-rotate prod":        {Account: "u", Label: "prod"},
		"xfer-rotate prod root@h": {Account: "root", Label: "prod-root"},
	} {
		asked := installFakeRegister(t, nil)
		installFakePlan(t, func(alias, login string) (tools.XferRoute, error) {
			if login == "root" { // the list has it under its own name
				alias = "prod-root"
			}
			return tools.XferRoute{Account: cmp.Or(login, "u"), Label: alias}, nil
		})
		installFakeRotate(t, box, id)
		want.HostFP, want.BoxPub, want.IDPub = "SHA256:prodfp", box, id
		if code := run(strings.Fields(command)); code != 0 || asked.called != 1 || asked.req != want {
			if asked.called == 1 && asked.req.Account != want.Account && !marked {
				marked = true
				t.Log("MUTATION-EFFECT keys-rotate-sends-servers-account")
			}
			t.Errorf("%s: exit %d, %d requests, %+v; want %+v", command, code, asked.called, asked.req, want)
		}
	}
	// A signer that knows no accounts is told none.
	asked := installFakeRegister(t, nil)
	installFakePlan(t, func(alias, _ string) (tools.XferRoute, error) { return tools.XferRoute{Label: alias}, nil })
	installFakeRotate(t, box, id)
	if code := run([]string{"xfer-rotate", "prod"}); code != 0 || asked.req.Account != "" {
		t.Errorf("exit %d, %+v", code, asked.req)
	}
}

// No key on the server changes before the signer has said that it will take the
// new ones.
func TestXferRotateLookupFirst(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{
		"prod": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: "SHA256:prodfp"},
	})
	box, id := freshXferLines(t)
	asked := installFakeRegister(t, nil)
	installFakePlan(t, func(string, string) (tools.XferRoute, error) { return tools.XferRoute{}, errors.New("not now") })
	rotated := installFakeRotate(t, box, id)
	code := 0
	marked := false
	text := captureStderr(t, func() { code = run([]string{"xfer-rotate", "prod"}) })
	if want := "sshgate xfer-rotate: not now\nNo key was changed.\n"; code != 1 || text != want || *rotated != 0 || asked.called != 0 {
		if *rotated != 0 && !marked {
			marked = true
			t.Log("MUTATION-EFFECT keys-rotate-changes-before-lookup")
		}
		t.Errorf("exit %d, %d rotations, %d requests:\n%s", code, *rotated, asked.called, text)
	}

	// Where a card is needed, the new keys go on it and nowhere else.
	for saved, wantCode := range map[bool]int{true: 0, false: 1} {
		var got []string
		installFakePlan(t, func(string, string) (tools.XferRoute, error) {
			if *rotated != 0 {
				if !marked {
					marked = true
					t.Log("MUTATION-EFFECT keys-rotate-changes-before-lookup")
				}
				t.Error("the keys were changed before the question")
			}
			return tools.XferRoute{Account: "u", Label: "prod", Enroll: func(_ context.Context, boxPub, idPub string) bool {
				got = []string{boxPub, idPub}
				return saved
			}}, nil
		})
		*rotated = 0
		text = captureStderr(t, func() { code = run([]string{"xfer-rotate", "prod"}) })
		if code != wantCode || !slices.Equal(got, []string{box, id}) || asked.called != 0 || strings.Contains(text, "sshgate xfer-register prod --box-pub") == saved {
			t.Errorf("saved %v: exit %d, card with %q, %d requests:\n%s", saved, code, got, asked.called, text)
		}
	}
}
