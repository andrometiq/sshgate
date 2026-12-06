package tools_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// TestRunBatch_EmptyCommandInList asserts a blank command anywhere in the
// list aborts up front with a 'commands[i] is empty' error naming the
// offending index, before any sign or SSH call.
func TestRunBatch_EmptyCommandInList(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cmds []string
		idx  string
	}{
		{"blank first", []string{"   ", "df -h"}, "commands[0]"},
		{"blank middle", []string{"df -h", "", "uptime"}, "commands[1]"},
		{"whitespace tab last", []string{"df -h", "uptime", "\t"}, "commands[2]"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newRegistryForBatch(t)
			sign := &batchSign{}
			ssh := &batchSSH{}
			runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

			_, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
				Alias:    "h1",
				Commands: c.cmds,
			})
			if err == nil {
				t.Fatal("RunBatch with a blank command = nil; want error")
			}
			if !strings.Contains(err.Error(), c.idx) || !strings.Contains(err.Error(), "is empty") {
				t.Errorf("err = %v; want '%s is empty'", err, c.idx)
			}
			if sign.calls != 0 {
				t.Error("Sign was called despite a blank command")
			}
			if len(ssh.calls) != 0 {
				t.Error("SSH was called despite a blank command")
			}
		})
	}
}

// TestRunBatch_MidBatchSSHError asserts a transport-layer SSH error partway
// through the batch returns the PARTIAL results gathered so far plus an
// error wrapping 'ssh exec [i]' (naming the failing index) and the
// underlying error.
func TestRunBatch_MidBatchSSHError(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	transportErr := errors.New("dial: connection reset by peer")
	// All reads; the second command's SSH dial fails at the transport
	// layer. The first read completes (so we get a partial result).
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "uptime", exit: 0, stdout: "up 3 days"},
			{match: "free -m", err: transportErr},
			{match: "df -h", exit: 0, stdout: "should-not-run"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"uptime", "free -m", "df -h"},
	})
	if err == nil {
		t.Fatal("RunBatch with a mid-batch SSH error = nil err; want a wrapped transport error")
	}
	if !errors.Is(err, transportErr) {
		t.Errorf("err = %v; want wrap of the transport error", err)
	}
	if !strings.Contains(err.Error(), "ssh exec [1]") {
		t.Errorf("err = %v; want 'ssh exec [1]' naming the failing index", err)
	}
	// Partial results: index 0 ran to completion; the batch stopped at
	// index 1 so index 2 never dialed.
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3 (pre-sized, partially filled)", len(out.Results))
	}
	if out.Results[0].Stdout != "up 3 days" {
		t.Errorf("Results[0].Stdout=%q; want the completed first read", out.Results[0].Stdout)
	}
	if len(ssh.calls) != 2 {
		t.Errorf("ssh.calls=%d; want 2 (third command never dialed)", len(ssh.calls))
	}
}

// TestRunBatch_SignatureCountMismatch asserts that when the signer releases
// a different number of envelopes than the plan has signed steps, RunBatch
// refuses (rather than mis-pairing signatures to commands) and never reaches
// the SSH layer.
func TestRunBatch_SignatureCountMismatch(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	writes := []string{"apt update", "apt install -y nginx"}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	a := withApprovals(t, runner)
	// Two signed steps, but the signer releases only one envelope.
	a.fail = func(kind string, _ int) error {
		if kind == "claim" && a.signatures == nil {
			if err := a.mint(); err != nil {
				return err
			}
			a.signatures = a.signatures[:1]
		}
		return nil
	}

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: writes,
		Reason:   "install nginx",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if !out.Denied || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictSignerIncompatible ||
		!strings.Contains(out.Reason, "do not match the approved plan") || len(out.Results) != 0 {
		t.Errorf("out = %+v; want a signer_incompatible refusal naming the plan mismatch", out)
	}
	if len(ssh.calls) != 0 {
		t.Error("SSH was called despite a signature-count mismatch")
	}
}

// TestRun_SignatureCountMismatch asserts the single-command run path errors
// when the signer releases anything other than exactly one envelope for its
// one signed step, and never reaches SSH.
func TestRun_SignatureCountMismatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		signed int // number of envelopes the fake releases
	}{
		{"zero signatures", 0},
		{"two signatures", 2},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fx := newSyncFixture(t)
			a := fx.approvals
			a.fail = func(kind string, _ int) error {
				if kind == "claim" && a.signatures == nil {
					if err := a.mint(); err != nil {
						return err
					}
					a.signatures = append(a.signatures, a.signatures...)[:c.signed]
				}
				return nil
			}

			out, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
			if err == nil {
				t.Fatalf("Run with %d signatures = nil; want error", c.signed)
			}
			if !strings.Contains(err.Error(), "do not match the approved plan") || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictSignerIncompatible {
				t.Errorf("err = %v, Denial %+v; want the signer_incompatible plan mismatch", err, out.Denial)
			}
			if fx.phased.count() != 0 {
				t.Error("SSH was called despite a signature-count mismatch")
			}
		})
	}
}

// TestRun_NilSignGuard asserts a nil Sign dependency is reported as a
// configuration error rather than panicking.
func TestRun_NilSignGuard(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	runner := &tools.Runner{Servers: r, Sign: nil, SSH: &fakeSSH{}}

	_, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err == nil {
		t.Fatal("Run with nil Sign = nil; want a 'Sign is nil' configuration error")
	}
	if !strings.Contains(err.Error(), "Sign is nil") {
		t.Errorf("err = %v; want 'Sign is nil'", err)
	}
}

// TestRun_NilSSHGuard asserts a nil SSH dependency is reported as a
// configuration error rather than panicking.
func TestRun_NilSSHGuard(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	runner := &tools.Runner{Servers: r, Sign: &fakeSign{}, SSH: nil}

	_, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err == nil {
		t.Fatal("Run with nil SSH = nil; want a 'SSH is nil' configuration error")
	}
	if !strings.Contains(err.Error(), "SSH is nil") {
		t.Errorf("err = %v; want 'SSH is nil'", err)
	}
}
