package tools_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func refusalOnTheWire(err error) error {
	return &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: err.Error()}
}

// signerRefusals is one refusal per name that a tool can get, and its class.
func signerRefusals(t *testing.T) map[string]*approvalplan.Refusal {
	t.Helper()
	unlisted := func(l serverlist.List) *approvalplan.Refusal {
		_, err := serverlist.Lookup(l, []serverlist.Target{{Step: 1, Name: "h1", Account: "u", Fingerprint: syncFingerprint}})
		var refusal *approvalplan.Refusal
		if !errors.As(err, &refusal) {
			t.Fatalf("Lookup: %v", err)
		}
		return refusal
	}
	other := approvalplan.ServerEntry{Name: "h1", Account: "u", Host: "h", Port: 22, Fingerprints: []string{"SHA256:" + strings.Repeat("C", 42) + "A"}}
	if err := other.Validate(); err != nil {
		t.Fatal(err)
	}
	return map[string]*approvalplan.Refusal{
		tools.VerdictServerNotEnrolled:  unlisted(serverlist.List{On: true}),
		tools.VerdictServerNameMismatch: unlisted(serverlist.List{On: true, Entries: []approvalplan.ServerEntry{other}}),
		tools.VerdictApprovalCanceled:   approvalplan.RefuseListChanged(),
		tools.VerdictSignerUnreachable:  approvalplan.RefuseListUnusable(),
		tools.VerdictSignerIncompatible: approvalplan.RefuseClientTooOld(),
	}
}

type toolAnswer struct {
	denial  *tools.Denial
	text    string
	calls   []string
	nothing bool // no step reached a server
}

// refusedTools calls each tool that asks for approval, on a signer that
// answers with fail.
func refusedTools(t *testing.T, fail func(kind string, n int) error) map[string]toolAnswer {
	t.Helper()
	out := map[string]toolAnswer{}
	ctx := context.Background()
	note := func(tool string, d *tools.Denial, err error, a *fakeApprovals, ran int) {
		text := ""
		if err != nil {
			text = err.Error()
		}
		out[tool] = toolAnswer{d, text, a.calls, ran == 0}
	}
	fx := newSyncFixture(t)
	fx.approvals.fail = fail
	run, err := fx.runner.Run(ctx, syncWrite())
	note("run", run.Denial, err, fx.approvals, fx.phased.count())

	b := newBatchFixture(t)
	b.approvals.fail = fail
	batch, err := b.runner.RunBatch(ctx, batchInput("systemctl restart a"))
	if err != nil || !batch.Denied {
		t.Errorf("run_batch: %+v, %v; want denied and no error", batch, err)
	}
	note("run_batch", batch.Denial, errors.New(batch.Reason), b.approvals, 0)

	x := newXferWorld(t)
	x.approvals.fail = fail
	transfer, err := x.runner.Transfer(ctx, xferRequest())
	note("transfer", transfer.Denial, err, x.approvals, 0)

	g := newGrantFixture(t)
	g.approvals.fail = fail
	grant, err := g.runner.RequestGrant(ctx, grantInput())
	note("request_grant", grant.Denial, err, g.approvals, g.phased.count())

	u, _, _, _ := updateFixture(t)
	u.approvals.fail = fail
	update, err := u.runner.UpdateGate(ctx, updateInput())
	note("update_gate", update.Denial, err, u.approvals, u.phased.count())

	r, _ := revokeFixture(t)
	r.approvals.fail = fail
	revoke, err := r.runner.RevokeServer(ctx, revokeInput())
	note("revoke_server", revoke.Denial, err, r.approvals, r.phased.count())
	return out
}

// Every tool that asks for approval passes the signer's sentence on, with the
// denial for it, and runs nothing.
func TestRefusalEveryTool(t *testing.T) {
	t.Parallel()
	for class, refusal := range signerRefusals(t) {
		t.Run(refusal.Name, func(t *testing.T) {
			t.Parallel()
			for tool, got := range refusedTools(t, func(string, int) error { return refusalOnTheWire(refusal) }) {
				if got.denial == nil || got.denial.VerdictClass != class || got.denial.Retryable {
					t.Errorf("%s: denial %+v; want %s", tool, got.denial, class)
				}
				if !strings.HasSuffix(got.text, refusal.Text) || strings.Contains(got.text, refusal.Name) {
					t.Errorf("%s: %q; want only the signer's sentence %q", tool, got.text, refusal.Text)
				}
				if !slices.Equal(got.calls, []string{"submit"}) || !got.nothing {
					t.Errorf("%s: signer calls %v, nothing ran: %v", tool, got.calls, got.nothing)
				}
			}
		})
	}
}

// The advice for an invalid request without a reason is about transfer keys and
// older signers. It must not reach somebody whose server isn't on the list.
func TestRefusalBeatsTransferAdvice(t *testing.T) {
	t.Parallel()
	refusal := signerRefusals(t)[tools.VerdictServerNotEnrolled]
	advice := []string{"xfer-register", "If the signer is older", "hosted signer"}
	told := func(got map[string]toolAnswer, tool string) bool {
		return slices.ContainsFunc(advice, func(a string) bool { return strings.Contains(got[tool].text, a) })
	}
	bare := refusedTools(t, func(string, int) error { return fakeWireError(approvalplan.CodeInvalidRequest) })
	named := refusedTools(t, func(string, int) error { return refusalOnTheWire(refusal) })
	for _, tool := range []string{"run", "transfer", "request_grant"} {
		if !told(bare, tool) {
			t.Errorf("%s: a bare invalid_request no longer gets the advice, so this test shows nothing: %q", tool, bare[tool].text)
		}
		if told(named, tool) || named[tool].denial.VerdictClass != tools.VerdictServerNotEnrolled {
			t.Errorf("%s: %q, %+v", tool, named[tool].text, named[tool].denial)
		}
	}
	// A message that only quotes a refusal is none.
	quoted := refusedTools(t, func(string, int) error {
		return &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: "bad reason: " + refusal.Error()}
	})
	if d := quoted["run"].denial; d != nil {
		t.Errorf("a quoted refusal got the denial %+v", d)
	}
}

// revoke_server must work for a server that never got on the list: what it
// signs only takes SSHGate off that server.
func TestRevokeUnlistedServer(t *testing.T) {
	t.Parallel()
	rule := func(a *fakeApprovals) func(string, int) error {
		return func(kind string, _ int) error {
			if kind != "submit" {
				return nil
			}
			d := a.drafts[len(a.drafts)-1]
			_, err := serverlist.Lookup(serverlist.List{On: true}, serverlist.Targets(d.CommandJob, d.StandingGrant, d.Transfer, d.MintAtPickup))
			if err != nil {
				return refusalOnTheWire(err)
			}
			return nil
		}
	}
	fx, path := revokeFixture(t)
	fx.approvals.fail = rule(fx.approvals)
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	if err != nil || !out.RemoteCleaned || !out.RegistryRemoved || len(onDisk(t, path)) != 0 {
		t.Fatalf("RevokeServer: %+v, %v", out, err)
	}
	other := newSyncFixture(t)
	other.approvals.fail = rule(other.approvals)
	if got, _ := other.runner.Run(context.Background(), syncWrite()); got.Denial == nil || got.Denial.VerdictClass != tools.VerdictServerNotEnrolled {
		t.Fatalf("the same signer signs another command for it: %+v", got)
	}
}

func TestRevokeServerMessageNamesList(t *testing.T) {
	t.Parallel()
	fx, _ := revokeFixture(t)
	out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
	want := "SSHGATE_REVOKED lines=1 dir=removed\nThe server may still be on the signer's list; the user can remove it there: /servers in Telegram, or the servers page."
	if err != nil || out.Message != want {
		t.Fatalf("message %q, %v", out.Message, err)
	}
}

// A card that was open when the list changed is canceled, and nobody did that
// to this request on purpose.
func TestCanceledByListChange(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]string{
		approvalplan.RefusalListChanged: "was canceled because the signer's server list changed; nothing ran",
		"":                              "was canceled before it was approved; nothing ran",
	} {
		fx := newSyncFixture(t)
		fx.approvals.decision = approvalplan.ApprovalCanceled
		fx.approvals.cancelReason = reason
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err == nil || !strings.HasSuffix(err.Error(), want) || verdict(out) != tools.VerdictApprovalCanceled || fx.phased.count() != 0 {
			t.Errorf("reason %q: %+v, %v", reason, out, err)
		}
	}
}

// The signer keeps no reason for a revoked request, so the text names both.
func TestRevokedTextNamesList(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.claimStatus = approvalplan.ClaimMaterializationError
	fx.approvals.claimReason = approvalplan.MintReasonRevoked
	out, err := fx.runner.Run(context.Background(), syncWrite())
	want := "Approval request " + out.RequestID + " ended before it ran: a person revoked it or changed the signer's server list. Nothing ran. Do not resubmit; ask the user."
	if err == nil || !strings.HasSuffix(err.Error(), want) || verdict(out) != tools.VerdictApprovalCanceled || fx.phased.count() != 0 {
		t.Fatalf("%+v, %v", out, err)
	}
}

// A claim answered with materialization_error{revoked} gives approval_canceled
// (stop_do_not_retry, not retryable) for both run and run_batch.
func TestRevokedClaimVerdict(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.claimStatus = approvalplan.ClaimMaterializationError
	fx.approvals.claimReason = approvalplan.MintReasonRevoked
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictApprovalCanceled ||
		out.Denial.RequiredAction != tools.ActionStopDoNotRetry || out.Denial.Retryable || fx.phased.count() != 0 {
		t.Errorf("run: %+v, %v", out, err)
	}

	b := newBatchFixture(t)
	b.approvals.claimStatus = approvalplan.ClaimMaterializationError
	b.approvals.claimReason = approvalplan.MintReasonRevoked
	batch, err := b.runner.RunBatch(context.Background(), batchInput("systemctl restart a"))
	if err != nil || !batch.Denied || batch.Denial == nil || batch.Denial.VerdictClass != tools.VerdictApprovalCanceled ||
		batch.Denial.RequiredAction != tools.ActionStopDoNotRetry || batch.Denial.Retryable || len(b.ssh.calls) != 0 {
		t.Errorf("run_batch: %+v, %v", batch, err)
	}
}

// The list is the signer's affair until a request needs a signature.
func TestListServersAsksNoSigner(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.fail = func(kind string, _ int) error { t.Errorf("list_servers called %s", kind); return nil }
	fx.runner.Sign, fx.runner.SSH = nil, nil
	out, err := fx.runner.ListServers(context.Background(), tools.ListServersInput{})
	if err != nil || len(out.Servers) != 1 || len(fx.approvals.calls) != 0 || fx.phased.count() != 0 {
		t.Fatalf("%+v, %v", out, err)
	}
}
