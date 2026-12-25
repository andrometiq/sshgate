//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// leaseServer is a gate dir whose lease.pub holds the key of signer.
type leaseServer struct {
	dir            string
	signer, holder ed25519.PrivateKey
}

func leaseLineOf(keys ...ed25519.PrivateKey) string {
	var lines strings.Builder
	for _, key := range keys {
		lines.WriteString(hex.EncodeToString(key.Public().(ed25519.PublicKey)) + "\n")
	}
	return lines.String()
}

func newLeaseServer(t *testing.T) leaseServer {
	t.Helper()
	server := leaseServer{t.TempDir(), newSigner(t), newSigner(t)}
	withGateDir(t, server.dir)
	server.setKeys(t, leaseLineOf(server.signer), 0o644)
	return server
}

func (s leaseServer) setKeys(t *testing.T, content string, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(s.dir, "lease.pub")
	mustWrite(t, path, content, mode)
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// line is command with a good lease, unless change makes it a bad one.
func (s leaseServer) line(t *testing.T, command string, change func(*sigwire.Lease)) string {
	t.Helper()
	now := time.Now().Unix()
	lease := sigwire.Lease{Host: testGateHostFP, User: testGateAccount, By: "laptop",
		Pub: s.holder.Public().(ed25519.PublicKey), IssuedAt: now - 10, Exp: now + 600}
	if change != nil {
		change(&lease)
	}
	issued, err := sigwire.IssueLease(s.signer, lease)
	if err != nil {
		t.Fatal(err)
	}
	line, err := sigwire.BindLease(issued, s.holder, command)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func (s leaseServer) lastAudit(t *testing.T) map[string]any {
	t.Helper()
	if strings.Contains(string(mustRead(t, filepath.Join(s.dir, "audit.log"))), "SSHGATE_LEASE") {
		t.Fatal("the audit log holds a lease")
	}
	rows := auditRecords(t, s.dir)
	return rows[len(rows)-1]
}

func (s leaseServer) wantRefused(t *testing.T, line, text, reason string) {
	t.Helper()
	code, out, stderr := runWith(t, line)
	if code != exitNoPermVal || out != "" || !strings.HasPrefix(stderr, "gate: "+text) || strings.Count(stderr, "\n") != 1 {
		t.Fatalf("MUTATION-EFFECT read-not-refused\nexit %d stdout %q stderr %q; want the refusal %q", code, out, stderr, text)
	}
	row := s.lastAudit(t)
	if row["deny_reason"] != reason || row["approval_status"] != "denied" || row["classification"] != "read" || row["exit_code"] != float64(exitNoPermVal) {
		t.Fatalf("audit row %v, want a denied read with %s", row, reason)
	}
}

// jailedOK is the result of a jail attempt that ran the command.
func jailedOK() gate.ExecResult {
	return gate.ExecResult{Jail: &confine.Facts{Profile: confine.ProfileROv1, ABI: 6}}
}

// TestWhatNeedsALease is the table of section 6 of the read lease spec.
func TestWhatNeedsALease(t *testing.T) {
	const read, envelope = "cat /dev/null", "SSHGATE_READ1 confined cat /dev/null"
	for _, tier := range []string{"read-only", "writable"} {
		t.Run(tier, func(t *testing.T) {
			server := newLeaseServer(t)
			signer := newSigner(t)
			if tier == "writable" {
				seedPub(t, server.dir, signer.Public().(ed25519.PublicKey), 0o644)
			}
			fake := withFakeAttempt(t, jailedOK(), nil)
			for _, line := range []string{read, envelope, "SSHGATE_READ1 confined " + sigwire.HostKeysCommand, "systemctl status sshd", sigwire.HostKeysCommand + " "} {
				server.wantRefused(t, line, sigwire.GateDenyLeaseMissing, "lease:refused")
				if fake.confined+fake.fallback != 0 {
					t.Fatalf("%q ran without a lease", line)
				}
			}
			for i, line := range []string{read, envelope} {
				if code, _, stderr := runWith(t, server.line(t, line, nil)); code != exitOK || stderr != "" || fake.confined != i+1 {
					t.Fatalf("%q with a lease: exit %d stderr %q, %d runs", line, code, stderr, fake.confined)
				}
				if row := server.lastAudit(t); row["lease_by"] != "laptop" || row["command"] != read || row["approval_status"] != "unsigned" {
					t.Fatalf("audit row %v", row)
				}
			}
			if code, _, stderr := runWith(t, sigwire.HostKeysCommand); code != exitOK || stderr != "" || fake.confined != 3 {
				t.Fatalf("host keys: exit %d stderr %q, %d runs", code, stderr, fake.confined)
			}
			for line, want := range map[string]string{"": "SSHGATE_OK\n", "SSHGATE_VERSION": "SSHGATE_VERSION rev=", "SSHGATE_KEYSET_STATUS": `{"format":`, "SSHGATE_JAIL": "{"} {
				if code, out, stderr := runWith(t, line); code != exitOK || !strings.HasPrefix(out, want) {
					t.Errorf("%q: exit %d stdout %q stderr %q", line, code, out, stderr)
				}
			}
			// A lease allows no write, and a prefix without a command is one.
			prefix, _, _ := strings.Cut(server.line(t, read, nil), " ")
			for _, line := range []string{server.line(t, "touch /must-not-exist", nil), prefix, prefix + " "} {
				if code, out, stderr := runWith(t, line); code != exitNoPermVal || out != "" || strings.Contains(stderr, sigwire.GateDenyLease) {
					t.Errorf("%q: exit %d stdout %q stderr %q", line, code, out, stderr)
				}
			}
			update := draftAfter(t, 0, []draftKey{keyOf(signer, "sign")}, keyOf(signer, "sign"))
			code, out, stderr := runWith(t, update.line(t, signer))
			if tier == "read-only" {
				if code != exitNoPermVal || !strings.Contains(stderr, "cannot add the first key") {
					t.Errorf("key set: exit %d stderr %q", code, stderr)
				}
				return
			}
			mustWrite(t, filepath.Join(server.dir, "gate"), capsMarker, 0o755)
			if code, out, stderr = runWith(t, update.line(t, signer)); code != exitOK || !strings.HasPrefix(out, "SSHGATE_KEYSET_OK") {
				t.Errorf("key set: exit %d stdout %q stderr %q", code, out, stderr)
			}
			reveal := freshPayload("cat /dev/null")
			reveal.Reveal = true
			for _, payload := range []sigwire.SigPayload{freshPayload("true > " + filepath.Join(server.dir, "written")), freshPayload(read), reveal} {
				if code, _, stderr := runWith(t, signedLine(t, signer, payload)); code != exitOK || stderr != "" {
					t.Errorf("signed %q: exit %d stderr %q", payload.Cmd, code, stderr)
				}
			}
			if !exists(filepath.Join(server.dir, "written")) {
				t.Error("the signed write did not run")
			}
		})
	}
}

func TestLeaseIsCheckedAgainstThisServerAndCommand(t *testing.T) {
	server := newLeaseServer(t)
	fake := withFakeAttempt(t, jailedOK(), nil)
	const read = "cat /dev/null"
	now := time.Now().Unix()
	stranger := server
	stranger.signer = newSigner(t)
	for name, bad := range map[string]struct{ line, text string }{
		"host":    {server.line(t, read, func(l *sigwire.Lease) { l.Host = "SHA256:another" }), sigwire.GateDenyLeaseHost},
		"account": {server.line(t, read, func(l *sigwire.Lease) { l.User = "root" }), sigwire.GateDenyLeaseAccount},
		"expired": {server.line(t, read, func(l *sigwire.Lease) { l.IssuedAt, l.Exp = now-600, now }), "read lease refused: it is good from "},
		"future":  {server.line(t, read, func(l *sigwire.Lease) { l.IssuedAt, l.Exp = now+400, now+900 }), "read lease refused: it is good from "},
		"signer":  {stranger.line(t, read, nil), sigwire.GateDenyLeaseKey},
		"command": {server.line(t, read, nil) + " /etc/passwd", sigwire.GateDenyLeaseUse},
		"envelope for the bare read": {strings.Replace(server.line(t, read, nil), " ", " SSHGATE_READ1 confined ", 1),
			sigwire.GateDenyLeaseUse},
		"garbage": {"SSHGATE_LEASE:x " + read, sigwire.GateDenyLeaseInvalid},
	} {
		t.Run(name, func(t *testing.T) { server.wantRefused(t, bad.line, bad.text, "lease:refused") })
	}
	t.Run("a caller that names no line", func(t *testing.T) {
		stderr := captureStderr(t, func() { execRead(nil, read, "unsigned", false, readFlags{}) })
		if stderr != "gate: "+sigwire.GateDenyLeaseMissing+"\n" {
			t.Errorf("stderr %q", stderr)
		}
	})
	if fake.confined+fake.fallback != 0 {
		t.Errorf("a refused read ran: %+v", fake)
	}
}

func TestLeasePubFile(t *testing.T) {
	server := newLeaseServer(t)
	second := newSigner(t)
	path := filepath.Join(server.dir, "lease.pub")
	const read = "cat /dev/null"
	good := strings.TrimSuffix(leaseLineOf(server.signer), "\n")
	withFakeAttempt(t, jailedOK(), nil)
	status := func(t *testing.T, want string) {
		t.Helper()
		if _, out, _ := runWith(t, "SSHGATE_KEYSET_STATUS"); !strings.HasSuffix(out, `,"lease":`+want+"}\n") {
			t.Fatalf("status %s, want the lease part %s", out, want)
		}
	}
	runs := func(t *testing.T, line string) {
		t.Helper()
		if code, _, stderr := runWith(t, line); code != exitOK || stderr != "" {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	}
	kid := func(key ed25519.PrivateKey) string { return sigwire.KeyID(key.Public().(ed25519.PublicKey)) }

	t.Run("no last newline", func(t *testing.T) {
		server.setKeys(t, good, 0o600)
		runs(t, server.line(t, read, nil))
		status(t, `{"state":"on","keys":["`+kid(server.signer)+`"]}`)
	})
	t.Run("four keys", func(t *testing.T) {
		third, fourth := newSigner(t), newSigner(t)
		server.setKeys(t, leaseLineOf(third, second, fourth, server.signer), 0o644)
		runs(t, server.line(t, read, nil))
		runs(t, leaseServer{server.dir, second, server.holder}.line(t, read, nil))
		server.wantRefused(t, read, sigwire.GateDenyLeaseMissing, "lease:refused")
		status(t, `{"state":"on","keys":["`+kid(third)+`","`+kid(second)+`","`+kid(fourth)+`","`+kid(server.signer)+`"]}`)
	})
	t.Run("another owner", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("only root can give a file away")
		}
		server.setKeys(t, good, 0o644)
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		runs(t, server.line(t, read, nil))
	})
	damaged := func(name string, prepare func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
			prepare(t)
			for _, line := range []string{read, server.line(t, read, nil)} {
				server.wantRefused(t, line, sigwire.GateDenyLeaseFile, "lease:refused")
			}
			runs(t, sigwire.HostKeysCommand)
			status(t, `{"state":"damaged","keys":[]}`)
		})
	}
	for name, content := range map[string]string{
		"empty": "", "blank line": good + "\n\n", "text": "not a key\n", "short": good[:62], "upper case": strings.ToUpper(good),
		"carriage return": good + "\r\n", "a bad second line": good + "\nx\n", "low-order key": strings.Repeat("00", 32),
		"five keys": leaseLineOf(server.signer, second, newSigner(t), newSigner(t), newSigner(t)),
	} {
		damaged(name, func(t *testing.T) { server.setKeys(t, content, 0o644) })
	}
	damaged("group can write", func(t *testing.T) { server.setKeys(t, good, 0o664) })
	damaged("others can write", func(t *testing.T) { server.setKeys(t, good, 0o646) })
	if os.Geteuid() != 0 {
		damaged("the account can't read it", func(t *testing.T) { server.setKeys(t, good, 0o000) })
	}
	damaged("directory", func(t *testing.T) { _ = os.Mkdir(path, 0o755) })
	damaged("dangling link", func(t *testing.T) { _ = os.Symlink("nowhere", path) })
	t.Run("absent", func(t *testing.T) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		runs(t, read)
		// A lease that nobody demands is ignored, even a bad one.
		runs(t, "SSHGATE_LEASE:x "+read)
		if row := server.lastAudit(t); row["command"] != read || row["lease_by"] != nil {
			t.Fatalf("audit row %v", row)
		}
		status(t, `{"state":"off","keys":[]}`)
	})
}

func TestLeaseCut(t *testing.T) {
	const read = "cat /dev/null"
	now := time.Now().Unix()
	issued := func(server leaseServer, iat, cut int64) string {
		return server.line(t, read, func(l *sigwire.Lease) { l.IssuedAt, l.Cut = iat, cut })
	}
	runs := func(t *testing.T, line string) {
		t.Helper()
		if code, _, stderr := runWith(t, line); code != exitOK || stderr != "" {
			t.Fatalf("MUTATION-EFFECT good-lease-refused\nexit %d stderr %q", code, stderr)
		}
	}
	withFakeAttempt(t, jailedOK(), nil)
	t.Run("ends older leases for good", func(t *testing.T) {
		server := newLeaseServer(t)
		kept := func(t *testing.T, want int64) {
			t.Helper()
			if got := strings.TrimSpace(string(mustRead(t, filepath.Join(server.dir, "lease.cut")))); got != fmt.Sprint(want) {
				t.Fatalf("MUTATION-EFFECT lease-cut-lost\nlease.cut is %s, want %d", got, want)
			}
		}
		runs(t, issued(server, now-60, 0))
		runs(t, issued(server, now-20, now-30))
		kept(t, now-30)
		for _, iat := range []int64{now - 60, now - 30} {
			server.wantRefused(t, issued(server, iat, 0), sigwire.GateDenyLeaseCut, "lease:refused")
			if row := server.lastAudit(t); row["lease_by"] != "laptop" {
				t.Fatalf("audit row %v", row)
			}
		}
		runs(t, issued(server, now-29, now-50))
		kept(t, now-30)
		runs(t, issued(server, now-5, now-10))
		kept(t, now-10)
		server.wantRefused(t, issued(server, now-20, now-30), sigwire.GateDenyLeaseCut, "lease:refused")
	})
	t.Run("a refused lease brings no cut", func(t *testing.T) {
		server := newLeaseServer(t)
		server.wantRefused(t, issued(server, now-20, now-30)+" x", sigwire.GateDenyLeaseUse, "lease:refused")
		if exists(filepath.Join(server.dir, "lease.cut")) {
			t.Fatal("a refused lease changed lease.cut")
		}
	})
	t.Run("damaged file", func(t *testing.T) {
		server := newLeaseServer(t)
		for _, content := range []string{"", "soon", "99999999999999999999999", fmt.Sprint(now + 86400)} {
			mustWrite(t, filepath.Join(server.dir, "lease.cut"), content, 0o600)
			runs(t, issued(server, now-60, 0))
			runs(t, issued(server, now-20, now-30))
			server.wantRefused(t, issued(server, now-60, 0), sigwire.GateDenyLeaseCut, "lease:refused")
		}
	})
	t.Run("file that can't be kept", func(t *testing.T) {
		server := newLeaseServer(t)
		if err := os.Mkdir(filepath.Join(server.dir, "lease.cut"), 0o755); err != nil {
			t.Fatal(err)
		}
		runs(t, issued(server, now-20, now-30))
		runs(t, issued(server, now-60, 0))
	})
	t.Run("a pipe in its place", func(t *testing.T) {
		server := newLeaseServer(t)
		if err := syscall.Mkfifo(filepath.Join(server.dir, "lease.cut"), 0o600); err != nil {
			t.Fatal(err)
		}
		runs(t, issued(server, now-20, now-30))
		server.wantRefused(t, issued(server, now-60, 0), sigwire.GateDenyLeaseCut, "lease:refused")
	})
	t.Run("no lock", func(t *testing.T) {
		server := newLeaseServer(t)
		if err := os.Mkdir(filepath.Join(server.dir, "lease.cut.lock"), 0o755); err != nil {
			t.Fatal(err)
		}
		runs(t, issued(server, now-20, now-30))
		server.wantRefused(t, issued(server, now-60, 0), sigwire.GateDenyLeaseCut, "lease:refused")
	})
	t.Run("a parallel gate with an older cut", func(t *testing.T) {
		server := newLeaseServer(t)
		path := filepath.Join(server.dir, "lease.cut")
		older := gateProcess{Dir: server.dir, Fallback: t.TempDir(), Line: issued(server, now-50, now-100), StopBefore: path}
		newer := gateProcess{Dir: server.dir, Fallback: t.TempDir(), Line: issued(server, now-10, now-20)}
		release, olderResults := startStoppedGate(t, older)
		pid, newerResults := startGate(t, newer)
		_, newerResults = waitsOrFinishes(t, pid, newerResults)
		release()
		mustFinish(t, olderResults)
		mustFinish(t, newerResults)
		if got := string(mustRead(t, path)); got != fmt.Sprintln(now-20) {
			t.Fatalf("lease.cut is %q, want the newer cut %d", got, now-20)
		}
	})
}

// TestLeaseStaysOutOfTheChild: the command sees its own text, not the lease.
func TestLeaseStaysOutOfTheChild(t *testing.T) {
	check := func(t *testing.T) {
		server := newLeaseServer(t)
		code, out, stderr := runWith(t, server.line(t, "env", nil))
		if code != exitOK || !strings.Contains(out, "PATH=") || strings.Contains(out, "SSHGATE_LEASE") {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
		}
		server.lastAudit(t)
	}
	t.Run("jailed", func(t *testing.T) { requireJail(t); check(t) })
	t.Run("not jailed", func(t *testing.T) {
		result, err := setupFailure("clone", syscall.EPERM)
		withFakeAttempt(t, result, err)
		check(t)
	})
}

// slowStat puts a `stat` first on PATH that prints a line, ignores SIGTERM and
// ends after about 10 seconds.
func slowStat(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	mustWrite(t, filepath.Join(bin, "stat"), "#!/bin/sh\ntrap '' TERM\necho first\nfor i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; done\n", 0o755)
	withEnv(t, "PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// endsSoon gives a lease between one and two seconds to live.
func endsSoon(l *sigwire.Lease) { l.Exp = time.Now().Unix() + 2 }

func waitForEnd(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Error("the lease does not end the command's context")
	}
}

func TestReadEndsWithItsLease(t *testing.T) {
	const ended = "gate: " + sigwire.GateLeaseEnded + "\n"
	for _, jail := range []string{"jailed", "not jailed"} {
		for _, command := range []string{"stat x", "stat x & true"} {
			if jail == "jailed" && command != "stat x" {
				continue // the jail ends with its shell
			}
			t.Run(jail+"/"+command, func(t *testing.T) {
				slowStat(t)
				if jail == "jailed" {
					requireJail(t)
				} else {
					result, err := setupFailure("clone", syscall.EPERM)
					withFakeAttempt(t, result, err)
				}
				server := newLeaseServer(t)
				start := time.Now()
				code, out, stderr := runWith(t, server.line(t, command, endsSoon))
				if elapsed := time.Since(start); code != exitNoPermVal || out != "first\n" || stderr != ended || elapsed > 5*time.Second {
					t.Fatalf("MUTATION-EFFECT read-outlives-its-lease\nexit %d stdout %q stderr %q after %v", code, out, stderr, elapsed)
				}
				row := server.lastAudit(t)
				if row["deny_reason"] != "lease:ended" || row["lease_by"] != "laptop" || row["approval_status"] != "unsigned" || row["exit_code"] != float64(exitNoPermVal) {
					t.Fatalf("audit row %v", row)
				}
			})
		}
	}
	t.Run("while the jail is set up", func(t *testing.T) {
		server := newLeaseServer(t)
		fallbacks := 0
		previous := executeCommand
		t.Cleanup(func() { executeCommand = previous })
		executeCommand = func(ctx context.Context, _ string, opts gate.ExecOpts) (gate.ExecResult, error) {
			if opts.Confine == nil {
				fallbacks++
			}
			waitForEnd(t, ctx)
			return setupFailure("clone", syscall.EPERM)
		}
		server.wantRefused(t, server.line(t, "stat x", endsSoon), sigwire.GateLeaseEnded, "lease:ended")
		if fallbacks != 0 {
			t.Error("the read was tried again")
		}
	})
	// The client may take longer to read the output than the lease lives.
	t.Run("not a command that finished in time", func(t *testing.T) {
		server := newLeaseServer(t)
		previous := executeCommand
		t.Cleanup(func() { executeCommand = previous })
		executeCommand = func(ctx context.Context, _ string, _ gate.ExecOpts) (gate.ExecResult, error) {
			waitForEnd(t, ctx)
			return jailedOK(), nil
		}
		if code, _, stderr := runWith(t, server.line(t, "stat x", endsSoon)); code != exitOK || stderr != "" {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})
}

func TestUpdateRefusesAGateThatChecksNoLeases(t *testing.T) {
	tree := treeGateBytes(t)
	old := bytes.ReplaceAll(tree, []byte("SSHGATE_GATE_CAPS{lease1}"), []byte("SSHGATE_GATE_CAPS{later1}"))
	if bytes.Equal(old, tree) {
		t.Fatal("this tree's gate has no lease marker")
	}
	for _, update := range []struct {
		name, leasePub string
		binary         []byte
		want           int
	}{
		{"old gate, lease on", leaseLineOf(newSigner(t)), old, exitDataErr},
		{"old gate, lease damaged", "x", old, exitDataErr},
		{"old gate, lease off", "", old, exitOK},
		{"this gate, lease on", leaseLineOf(newSigner(t)), tree, exitOK},
	} {
		t.Run(update.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			installed := filepath.Join(dir, "gate")
			mustWrite(t, installed, "old gate", 0o755)
			if update.leasePub != "" {
				mustWrite(t, filepath.Join(dir, "lease.pub"), update.leasePub, 0o644)
			}
			code, out, stderr := runWithStdin(t, signedUpdate(t, priv, update.binary), update.binary)
			if code != update.want {
				t.Fatalf("exit %d stdout %q stderr %q, want %d", code, out, stderr, update.want)
			}
			want := update.binary
			if update.want != exitOK {
				want = []byte("old gate")
				if out != "" || !strings.Contains(stderr, "lease.pub") || exists(installed+".bak") {
					t.Errorf("stdout %q stderr %q, backup made %v", out, stderr, exists(installed+".bak"))
				}
			}
			if !bytes.Equal(mustRead(t, installed), want) {
				t.Error("the wrong gate is installed")
			}
		})
	}
}
