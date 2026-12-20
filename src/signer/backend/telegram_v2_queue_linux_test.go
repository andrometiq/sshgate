//go:build linux

package backend

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// signerProcess is one signer process wired as the binary wires it: the
// durable journal, a real ApprovalRuntime with its snapshots, and a fresh
// Telegram backend. Everything but the journal dies with the process.
type signerProcess struct {
	f       *callbackFixture // backend, API and audit view; f.engine is unused
	runtime *signerkit.ApprovalRuntime
	audit   *commandAudit
	clock   *elapsedtest.Fake
}

func startSignerProcess(t *testing.T, journal string, wall time.Time) *signerProcess {
	t.Helper()
	notifier, api, _ := legacyNotifierFixture(t)
	backend := notifier.backend
	backend.logger = log.New(io.Discard, "", 0)
	backend.notifications = make(chan func(), 256)
	if err := backend.chatStore.Save(42); err != nil {
		t.Fatal(err)
	}
	audit := &commandAudit{}
	backend.CommandAudit = audit
	clock := elapsedtest.NewFake(wall)
	store, err := lc.OpenFileStore(journal, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := lc.NewLegacyService(lc.LegacyConfig{Clock: clock, LegacyNotifier: notifier, AuditWriter: &callbackAudit{}})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{Store: store, Legacy: legacy, NewEngine: func(s lc.Store) (*lc.Engine, error) {
		return lc.New(lc.Config{Store: s, Clock: clock, Freezer: approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshotter{}, Notifier: backend})
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.AttachApprovalCallbacks(runtime, notifier); err != nil {
		t.Fatal(err)
	}
	p := &signerProcess{&callbackFixture{backend: backend, api: api, clock: clock}, runtime, audit, clock}
	t.Cleanup(func() { p.stop(t) })
	return p
}

// stop ends the process as shutdown does: callbacks first, then the runtime,
// which releases the journal. A second stop is a no-op.
func (p *signerProcess) stop(t *testing.T) {
	p.f.backend.CloseApprovalCallbacks()
	if err := p.runtime.Close(); err != nil {
		t.Error(err)
	}
}

func (p *signerProcess) submit(t *testing.T, principal string, id int) {
	t.Helper()
	engine, err := p.runtime.Current()
	if err == nil {
		_, err = engine.Submit(t.Context(), principal, pendingDraft(id))
	}
	if err != nil {
		t.Fatal(err)
	}
	p.clock.Advance(time.Second)
}

func (p *signerProcess) command(t *testing.T, text string) []approvalAPICall {
	t.Helper()
	p.f.sent(t)
	p.f.api.reset()
	p.f.backend.dispatch(commandUpdate(1, text))
	return p.f.sent(t)
}

// status reads a record's durable decision through the runtime's generation.
func (p *signerProcess) status(t *testing.T, principal string, id int) ap.ApprovalStatus {
	t.Helper()
	engine, err := p.runtime.Current()
	if err != nil {
		t.Fatal(err)
	}
	view, err := engine.Get(principal, st.ID(id))
	if err != nil {
		t.Fatal(err)
	}
	return view.ApprovalStatus
}

func wantStatuses(t *testing.T, p *signerProcess, want map[[2]any]ap.ApprovalStatus) {
	t.Helper()
	for key, status := range want {
		if got := p.status(t, key[0].(string), key[1].(int)); got != status {
			t.Fatalf("%s/%d: %s, want %s", key[0], key[1], got, status)
		}
	}
}

// Spec D1 tests (r5.1), end to end through the real runtime: two principals'
// records with one request_id are two /pending items with different handles,
// /cancel <request_id> is refused as ambiguous, and /cancel <handle> and a
// /deny_all confirmation each cancel exactly the named records (C-37, D-5).
func TestQueueCommandsTwoPrincipalsEndToEnd(t *testing.T) {
	t.Parallel()
	p := startSignerProcess(t, filepath.Join(t.TempDir(), "approvals"), st.T0)
	p.submit(t, st.PrincipalA, 1)
	p.submit(t, st.PrincipalB, 1)
	p.submit(t, st.PrincipalA, 2)
	a1, b1, a2 := handleOf(st.PrincipalA, 1), handleOf(st.PrincipalB, 1), handleOf(st.PrincipalA, 2)

	sent := p.command(t, "/pending")
	if len(sent) != 1 || a1 == b1 {
		t.Fatalf("pending: %+v", sent)
	}
	list := sent[0].form.Get("text")
	for i, h := range []string{a1, b1, a2} {
		if !strings.Contains(list, "\n\n"+string(rune('1'+i))+". Record "+h+" ") {
			t.Fatalf("item %d (%s) missing:\n%s", i+1, h, list)
		}
	}
	if strings.Count(list, "id "+st.ID(1)+" ") != 2 {
		t.Fatalf("both principals' request_id must show:\n%s", list)
	}

	sent = p.command(t, "/cancel "+st.ID(1))
	if len(sent) != 1 || sent[0].form.Get("text") != "ambiguous id — use the handle from /pending" || sent[0].form.Get("reply_markup") != "" {
		t.Fatalf("ambiguous: %+v", sent)
	}
	if got := transitions(p.audit); len(got) != 1 || got[0] != "command_refused{ambiguous_id}" {
		t.Fatalf("ambiguous audit: %v", got)
	}

	p.command(t, "/cancel "+b1)
	text, _, cb := p.f.offer(t)
	if !strings.Contains(text, "\n1. Record "+b1+" ") || strings.Contains(text, a1) {
		t.Fatalf("cancel offer:\n%s", text)
	}
	if answers := p.f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
		t.Fatalf("cancel: %v", answers)
	}
	wantStatuses(t, p, map[[2]any]ap.ApprovalStatus{{st.PrincipalA, 1}: ap.ApprovalPending, {st.PrincipalB, 1}: ap.ApprovalCanceled, {st.PrincipalA, 2}: ap.ApprovalPending})

	p.command(t, "/deny_all")
	text, _, cb = p.f.offer(t)
	if !strings.Contains(text, "\n1. Record "+a1+" ") || !strings.Contains(text, "\n2. Record "+a2+" ") || strings.Contains(text, b1) {
		t.Fatalf("deny_all offer:\n%s", text)
	}
	p.submit(t, st.PrincipalB, 2)
	if answers := p.f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 2 of 2." {
		t.Fatalf("deny_all: %v", answers)
	}
	wantStatuses(t, p, map[[2]any]ap.ApprovalStatus{{st.PrincipalA, 1}: ap.ApprovalCanceled, {st.PrincipalB, 1}: ap.ApprovalCanceled, {st.PrincipalA, 2}: ap.ApprovalCanceled, {st.PrincipalB, 2}: ap.ApprovalPending})
	if got := transitions(p.audit); len(got) != 1 {
		t.Fatalf("a successful command was audited as a refusal: %v", got)
	}
}

// §1.3 item 24, with a real restart between the snapshot and its
// confirmation: the old button answers "snapshot expired — send the command
// again" and cancels nothing; what was canceled before stays canceled; the
// command sent again works.
func TestSnapshotConfirmAfterSignerRestart(t *testing.T) {
	t.Parallel()
	journal := filepath.Join(t.TempDir(), "approvals")
	before := startSignerProcess(t, journal, st.T0)
	before.submit(t, st.PrincipalA, 1)
	before.submit(t, st.PrincipalB, 1)
	before.submit(t, st.PrincipalA, 2)
	before.command(t, "/cancel "+handleOf(st.PrincipalA, 2))
	_, _, cb := before.f.offer(t)
	if answers := before.f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
		t.Fatalf("cancel before restart: %v", answers)
	}
	before.command(t, "/deny_all")
	_, _, stale := before.f.offer(t)
	before.stop(t)

	after := startSignerProcess(t, journal, st.T0.Add(time.Minute))
	tap := *stale
	tap.ID = "after-restart"
	if answers := after.f.tap(t, &tap); len(answers) != 1 || answers[0] != "snapshot expired — send the command again" {
		t.Fatalf("stale confirmation: %v", answers)
	}
	if got := transitions(after.audit); len(got) != 1 || got[0] != "confirm_refused{unknown}" {
		t.Fatalf("stale confirmation audit: %v", got)
	}
	if sent := after.f.sent(t); len(sent) != 0 {
		t.Fatalf("a refused confirmation sent: %+v", sent)
	}
	wantStatuses(t, after, map[[2]any]ap.ApprovalStatus{{st.PrincipalA, 1}: ap.ApprovalPending, {st.PrincipalB, 1}: ap.ApprovalPending, {st.PrincipalA, 2}: ap.ApprovalCanceled})

	after.command(t, "/deny_all")
	_, _, fresh := after.f.offer(t)
	if fresh.Data == stale.Data {
		t.Fatal("the new process reissued the old snapshot")
	}
	if answers := after.f.tap(t, fresh); len(answers) != 1 || answers[0] != "Canceled 2 of 2." {
		t.Fatalf("deny_all after restart: %v", answers)
	}
	wantStatuses(t, after, map[[2]any]ap.ApprovalStatus{{st.PrincipalA, 1}: ap.ApprovalCanceled, {st.PrincipalB, 1}: ap.ApprovalCanceled, {st.PrincipalA, 2}: ap.ApprovalCanceled})
}
