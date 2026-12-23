package tools_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// revoke_server on the v2 path (spec A13b c5, E29a rows A1-A5; parity rows
// for revoke_server_test.go): a one-step signed_admin job, TTL 60, reason
// required; the alias leaves the registry only after succeeded.

var revokeEntry = registry.Entry{Host: "1.2.3.4", Port: 2222, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()}

// revokeFixture is a sync fixture whose registry file path is known, holding
// "h1", and whose gate prints a valid revoke receipt.
func revokeFixture(t *testing.T) (*syncFixture, string) {
	t.Helper()
	fx := newSyncFixture(t)
	path := filepath.Join(t.TempDir(), "servers.json")
	servers, err := registry.New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("h1", revokeEntry); err != nil {
		t.Fatal(err)
	}
	fx.runner.Servers, fx.servers = servers, servers
	fx.phased.stdout = "SSHGATE_REVOKED lines=1 dir=removed\n"
	return fx, path
}

func revokeInput() tools.RevokeServerInput {
	return tools.RevokeServerInput{Alias: "h1", Reason: "decommission the box"}
}

// onDisk reads the registry back from disk, as another process would.
func onDisk(t *testing.T, path string) map[string]registry.Entry {
	t.Helper()
	servers, err := registry.New(path)
	if err != nil {
		t.Fatal(err)
	}
	return servers.List()
}

// A5: the draft is one signed_admin SSHGATE_REVOKE step, TTL 60, bound to the
// registry's fingerprint, with the reason; the signed wire goes out once; the
// receipt makes it succeeded, and servers.json read back from disk no longer
// holds the alias.
func TestRevokeServer_HappyPath(t *testing.T) {
	t.Parallel()
	fx, path := revokeFixture(t)
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	if err != nil {
		t.Fatalf("RevokeServer: %v", err)
	}
	if !out.RemoteCleaned || !out.RegistryRemoved || out.Alias != "h1" || out.ExecutionStatus != "succeeded" ||
		!slices.Equal(out.ExecutedOrdinals, []int{1}) || !strings.HasPrefix(out.Message, "SSHGATE_REVOKED lines=1 dir=removed\n") || out.Denial != nil {
		t.Fatalf("output = %+v", out)
	}
	a := fx.approvals
	d := a.drafts[0]
	step := d.CommandJob.Steps[0]
	if d.Rationale != revokeInput().Reason || len(d.CommandJob.Steps) != 1 || step.Route != approvalplan.RouteSignedAdmin ||
		step.ExactCommand != "SSHGATE_REVOKE" || step.SignatureTTLSeconds != 60 || step.Target.TrustedHostFingerprint != syncFingerprint {
		t.Fatalf("draft = %+v step %+v", d, step)
	}
	if len(fx.phased.execs) != 1 || fx.phased.execs[0].Wire != a.signatures[0]+" SSHGATE_REVOKE" || !strings.HasPrefix(fx.phased.execs[0].Wire, "SSHGATE_SIG:") {
		t.Fatalf("dispatches = %+v", fx.phased.execs)
	}
	if _, ok := onDisk(t, path)["h1"]; ok {
		t.Fatal("servers.json still holds the alias after a confirmed revoke")
	}
	if len(a.reports) != 1 || a.reports[0].Class != approvalplan.ClassSucceeded {
		t.Fatalf("reports %+v", a.reports)
	}
}

// A revoke of a read-only (Tier-1) server, and one with no reason, are
// refused before any signer call, nothing reaches the host, and the alias
// stays. The Tier-1 text is the actionable manual path.
func TestRevokeServer_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		setup   func(fx *syncFixture, in *tools.RevokeServerInput)
		verdict string
		texts   []string
	}{
		{"Tier-1", func(fx *syncFixture, _ *tools.RevokeServerInput) {
			e := revokeEntry
			e.ReadOnly = true
			fx.servers.Remove("h1")
			fx.servers.Add("h1", e)
		}, tools.VerdictReadOnlyServer, []string{"read-only", "h1", "sshgate add"}},
		{"no reason", func(_ *syncFixture, in *tools.RevokeServerInput) { in.Reason = "" }, tools.VerdictReasonRequired, []string{"needs a reason"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, path := revokeFixture(t)
			in := revokeInput()
			tc.setup(fx, &in)
			out, err := fx.runner.RevokeServer(context.Background(), in)
			if err == nil || out.Denial == nil || out.Denial.VerdictClass != tc.verdict || out.RemoteCleaned || out.RegistryRemoved ||
				len(fx.approvals.calls) != 0 || fx.phased.count() != 0 {
				t.Fatalf("RevokeServer = %+v, %v; calls %v", out, err, fx.approvals.calls)
			}
			for _, w := range tc.texts {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v; want %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "/sshgate:revoke") {
				t.Errorf("err = %v gives circular /sshgate:revoke advice", err)
			}
			if _, ok := onDisk(t, path)["h1"]; !ok {
				t.Fatal("alias removed by a refused revoke")
			}
		})
	}
}

func TestRevokeServer_UnknownAlias(t *testing.T) {
	t.Parallel()
	fx, _ := revokeFixture(t)
	_, err := fx.runner.RevokeServer(context.Background(), tools.RevokeServerInput{Alias: "nope", Reason: "x"})
	if err == nil || !strings.Contains(err.Error(), "nope") || len(fx.approvals.calls) != 0 {
		t.Fatalf("err = %v; calls %v", err, fx.approvals.calls)
	}
}

// Endings before anything ran keep the alias and carry the coordinator's
// Denial (Denial remediation, S:1983): denied, an expired pending request, an
// unreachable signer, and a Claim expired after approved (C-60: the
// non-retryable expired_unexecuted with one negative report).
func TestRevokeServer_EndingsBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		setup    func(a *fakeApprovals)
		verdict  string
		sentinel error
		status   string
	}{
		{"denied", func(a *fakeApprovals) { a.decision = approvalplan.ApprovalDenied }, tools.VerdictApprovalDenied, signpkg.ErrDenied, ""},
		{"expired while pending", func(a *fakeApprovals) { a.decision = approvalplan.ApprovalExpired }, tools.VerdictApprovalTimeout, signpkg.ErrTimeout, ""},
		{"unreachable", func(a *fakeApprovals) { a.fail = func(string, int) error { return errDial } }, tools.VerdictNoSignerConfigured, signpkg.ErrUnreachable, ""},
		{"claim expired after approved", func(a *fakeApprovals) { a.claimStatus = approvalplan.ClaimExpired }, tools.VerdictExpiredUnexecuted, nil, "expired_unexecuted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, path := revokeFixture(t)
			tc.setup(fx.approvals)
			out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
			if err == nil || out.Denial == nil || out.Denial.VerdictClass != tc.verdict || out.ExecutionStatus != tc.status ||
				len(out.ExecutedOrdinals) != 0 || out.RemoteCleaned || out.RegistryRemoved || fx.phased.count() != 0 {
				t.Fatalf("RevokeServer = %+v, %v", out, err)
			}
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Fatalf("err = %v; want %v", err, tc.sentinel)
			}
			if _, ok := onDisk(t, path)["h1"]; !ok {
				t.Fatal("alias removed though nothing ran")
			}
		})
	}
}

// A1-A4: the gate ran the revoke, but nothing confirmed it. Each keeps the
// alias on disk, carries the execution fields with its error, and is reported
// once with the executed mask [1]. A3/A4 are indeterminate with no retry
// text; A2b says the server may have been partly revoked and never
// "refused"; A1 (a receipt with a non-zero exit) is failed, never success.
func TestRevokeServer_UnconfirmedKeepsTheAlias(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, stdout string
		exit         int
		status       string
		class        approvalplan.JobClass
		want         string
		forbid       []string
	}{
		{"A3 no receipt", "nothing interesting\n", 0, "indeterminate", approvalplan.ClassIndeterminate, "without the revoke receipt", []string{"retry"}},
		{"A4 malformed receipt", "SSHGATE_REVOKED lines=x dir=removed\n", 0, "indeterminate", approvalplan.ClassIndeterminate, "malformed revoke receipt", []string{"retry"}},
		{"A2b exit 1", "", 1, "failed", approvalplan.ClassFailed, "may have been partly revoked", []string{"refused"}},
		{"A1 receipt, exit 1", "SSHGATE_REVOKED dir=removed\n", 1, "failed", approvalplan.ClassFailed, "did not confirm revoke", nil},
		{"A2a exit 77", "", 77, "failed", approvalplan.ClassFailed, "did not confirm revoke", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, path := revokeFixture(t)
			fx.phased.stdout, fx.phased.exit = tc.stdout, tc.exit
			out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
			if err == nil || out.ExecutionStatus != tc.status || !slices.Equal(out.ExecutedOrdinals, []int{1}) || out.Annotation == "" ||
				out.RemoteCleaned || out.RegistryRemoved || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RevokeServer = %+v, %v", out, err)
			}
			for _, f := range tc.forbid {
				if strings.Contains(strings.ToLower(err.Error()), f) {
					t.Errorf("err = %v; must not say %q", err, f)
				}
			}
			if tc.status == "indeterminate" && (out.Denial == nil || out.Denial.VerdictClass != tools.VerdictExecutionIndeterminate || out.Denial.Retryable) {
				t.Fatalf("Denial = %+v", out.Denial)
			}
			rep := fx.approvals.reports
			if len(rep) != 1 || rep[0].Class != tc.class || !slices.Equal(rep[0].ExecutedOrdinals, []int{1}) {
				t.Fatalf("reports %+v", rep)
			}
			if _, ok := onDisk(t, path)["h1"]; !ok {
				t.Fatal("alias removed without a confirmed revoke")
			}
		})
	}
}

// A revoke that the gate confirmed stays succeeded when the registry cannot
// be written: registry_removed false, and the error names the manual removal.
func TestRevokeServer_RegistryRemoveFailsAfterSuccess(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the read-only directory")
	}
	fx, path := revokeFixture(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	if err == nil || out.ExecutionStatus != "succeeded" || !out.RemoteCleaned || out.RegistryRemoved ||
		!strings.Contains(err.Error(), "Remove the alias by hand") || !strings.Contains(err.Error(), "sshgate revoke h1") {
		t.Fatalf("RevokeServer = %+v, %v", out, err)
	}
	if _, ok := onDisk(t, path)["h1"]; !ok {
		t.Fatal("alias gone from disk though the write failed")
	}
	if _, ok := fx.servers.Get("h1"); !ok {
		t.Fatal("alias gone from memory: Remove did not roll back after the failed write")
	}
}

// P3-11, narrowed: aliases another process adds to servers.json during the
// approval wait, and after the pre-start guard's own reload (at the report),
// both survive the revoke's Remove, because Get reloads first.
func TestRevokeServer_ConcurrentAddSurvives(t *testing.T) {
	t.Parallel()
	fx, path := revokeFixture(t)
	add := func(alias string) {
		other, err := registry.New(path)
		if err == nil {
			err = other.Add(alias, registry.Entry{Host: "5.6.7.8", Port: 22, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()})
		}
		if err != nil {
			t.Error(err)
		}
	}
	a := fx.approvals
	a.decision = approvalplan.ApprovalPending
	a.fail = func(kind string, n int) error {
		switch {
		case kind == "wait" && n == 1:
			add("added-during-wait")
			a.decideLocked(approvalplan.ApprovalApproved)
		case kind == "report" && n == 1:
			add("added-after-run")
		}
		return nil
	}
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	disk := onDisk(t, path)
	if err != nil || !out.RegistryRemoved {
		t.Fatalf("RevokeServer = %+v, %v", out, err)
	}
	if _, ok := disk["h1"]; ok {
		t.Fatal("revoked alias still on disk")
	}
	for _, alias := range []string{"added-during-wait", "added-after-run"} {
		if _, ok := disk[alias]; !ok {
			t.Fatalf("the revoke's Remove dropped %s, which another process added", alias)
		}
	}
}

// Released signatures that do not match the frozen step (here one too many)
// end with signer_incompatible, nothing dispatched, one negative report, and
// the alias kept.
func TestRevokeServer_SignatureMismatchRunsNothing(t *testing.T) {
	t.Parallel()
	fx, path := revokeFixture(t)
	a := fx.approvals
	a.fail = func(kind string, n int) error {
		if kind == "claim" && n == 1 && a.mint() == nil {
			a.signatures = append(a.signatures, a.signatures[0])
		}
		return nil
	}
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictSignerIncompatible || fx.phased.count() != 0 ||
		len(a.reports) != 1 || a.reports[0].Class != approvalplan.ClassFailedNotStarted {
		t.Fatalf("RevokeServer = %+v, %v; reports %+v", out, err, a.reports)
	}
	if _, ok := onDisk(t, path)["h1"]; !ok {
		t.Fatal("alias removed though nothing ran")
	}
}

func TestRevokeServer_NilRegistryRejected(t *testing.T) {
	t.Parallel()
	runner := &tools.Runner{}
	if _, err := runner.RevokeServer(context.Background(), revokeInput()); err == nil {
		t.Fatal("expected error with nil Servers")
	}
}

func TestRevokeServer_EmptyAlias(t *testing.T) {
	t.Parallel()
	fx, _ := revokeFixture(t)
	if _, err := fx.runner.RevokeServer(context.Background(), tools.RevokeServerInput{Reason: "x"}); err == nil || len(fx.approvals.calls) != 0 {
		t.Fatal("expected error for empty alias, before any signer call")
	}
}
