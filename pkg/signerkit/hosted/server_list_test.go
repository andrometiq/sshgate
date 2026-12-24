package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// newListFixture is a machineFixture whose freezer asks the server list.
func newListFixture(t *testing.T) machineFixture {
	t.Helper()
	f := newMachineFixture(t)
	f.e.config.Freezer = listFreezer()
	f.e.config.LegacyStore = f.db
	return f
}

func listFreezer() ordinaryFreezer {
	return ordinaryFreezer{validity: time.Hour, checkKeyset: func(*ap.CommandJob) error { return nil }}
}

// listEntry is the entry of a server that approvalDraft and EnrollDraft know.
func listEntry(name string) ap.ServerEntry {
	return statetest.EnrollDraft(statetest.ID(1), statetest.T0, false, name).EnrollServers.Servers[0].ServerEntry
}

func readServerList(t testing.TB, db *sqlitestore.DB) (serverlist.List, sqlitestore.ListState) {
	t.Helper()
	list, state, err := db.ServerList(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return list, state
}

// setList makes the servers called names the whole list, in the name of root.
func (f machineFixture) setList(t testing.TB, on bool, names ...string) {
	t.Helper()
	list := serverlist.List{On: on}
	for _, name := range names {
		list.Entries = append(list.Entries, listEntry(name))
	}
	f.saveList(t, list)
}

func (f machineFixture) saveList(t testing.TB, list serverlist.List) {
	t.Helper()
	ctx := context.Background()
	tx, err := f.db.BeginV2(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	old, _, err := f.db.ServerList(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SaveServerList(ctx, tx, old, list, "root", f.clock.Wall()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (f machineFixture) removeServer(t testing.TB, name string) {
	t.Helper()
	_, state := readServerList(t, f.db)
	if _, err := f.db.RemoveServer(context.Background(), name, state.Revision, "root", f.clock.Wall(), nil); err != nil {
		t.Fatal(err)
	}
}

const (
	breakList  = `UPDATE servers SET host = 'not a host'`
	repairList = `UPDATE servers SET host = name || '.example.net'`
)

// jobFor is the job of approvalDraftAt for another server.
func (f machineFixture) jobFor(id int, alias string) ap.ApprovalDraft {
	draft := approvalDraftAt(id, f.clock.Wall())
	step := &draft.CommandJob.Steps[0]
	step.Target = statetest.Route(alias)
	step.Target.TrustedHostFingerprint = listEntry(alias).Fingerprints[0]
	step.RegistryEntryDigest = step.Target.Digest()
	return draft
}

func (f machineFixture) send(t *testing.T, draft ap.ApprovalDraft) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(laptopKey, "POST", aw.HostedRoot, submitBody(t, draft))
}

func (f machineFixture) mustSend(t *testing.T, draft ap.ApprovalDraft) {
	t.Helper()
	approvalHTTPResponse(t, aw.KindSubmit, f.send(t, draft))
}

// submitGrant sends a grant past the HTTP plane, which takes none.
func (f machineFixture) submitGrant(t *testing.T, id int, alias string) {
	t.Helper()
	draft := statetest.GrantDraft(statetest.ID(id), alias, 24*time.Hour, f.clock.Wall())
	target := f.jobFor(id, alias).CommandJob.Steps[0].Target
	draft.StandingGrant.TrustedHostFingerprint, draft.StandingGrant.RegistryEntryDigest = target.TrustedHostFingerprint, target.Digest()
	caller := context.WithValue(context.Background(), machineCallerContextKey{}, machineCaller{"laptop", tokenSHA256(laptopKey)})
	if _, err := f.e.Submit(caller, "laptop", "", draft); err != nil {
		t.Fatal(err)
	}
}

func (f machineFixture) enrollDraft(id int, turnOn bool, names ...string) ap.ApprovalDraft {
	return statetest.EnrollDraft(statetest.ID(id), f.clock.Wall(), turnOn, names...)
}

// tap is operator's vote on a v2 request of laptop, through the engine.
func (f machineFixture) tap(t testing.TB, operator string, id int, decision string) (ap.Answer, error) {
	t.Helper()
	row, err := f.db.ReadV2(context.Background(), laptopRequest(id))
	if err != nil {
		t.Fatal(err)
	}
	header := row.Record.Header
	return f.e.Vote(context.Background(), row.Key, ap.CastVote{Operator: operator, Decision: decision, Authn: "session", Flags: ap.VoteFlags{DenyVeto: true},
		Hosted: &ap.HostedTap{PlanHash: header.PlanHash, Revision: 1, Digest: header.Assist.Digest, Actions: ap.ActionsAt(1)}})
}

func laptopRequest(id int) sqlitestore.V2Key {
	return sqlitestore.V2Key{ClientID: "laptop", RequestID: statetest.ID(id)}
}

// approve sends draft and approves it, so that a claim gets signatures.
func (f machineFixture) approve(t *testing.T, id int, draft ap.ApprovalDraft) ap.Claim {
	t.Helper()
	f.mustSend(t, draft)
	return f.decide(t, "laptop", id, ap.VoteApprove)
}

func (f machineFixture) sendClaim(t *testing.T, id int, claim ap.Claim) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(laptopKey, "POST", aw.HostedRoot+"/"+statetest.ID(id)+"/claim", claimBody(t, claim))
}

func (f machineFixture) claim(t *testing.T, id int, claim ap.Claim) aw.ClaimAnswer {
	t.Helper()
	return *approvalHTTPResponse(t, aw.KindClaim, f.sendClaim(t, id, claim)).Claim
}

// requireNoSignature fails if an answer or the stored record has a signature.
func (f machineFixture) requireNoSignature(t *testing.T, id int, w *httptest.ResponseRecorder) {
	t.Helper()
	if strings.Contains(w.Body.String(), approvalHTTPSignature) {
		mutationEffect(t, "stale-signature-sent", "the answer has a signature: %s", w.Body)
	}
	if strings.Contains(string(f.read(t, "laptop", id).RecordJSON), approvalHTTPSignature) {
		mutationEffect(t, "stale-signature-kept", "the record keeps a signature")
	}
}

func (f machineFixture) reconcile(t *testing.T) {
	t.Helper()
	if err := f.e.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// refusalOf is the text of a refused submit, "" for an accepted one.
func refusalOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	got, err := aw.ClassifyHostedResponse(aw.KindSubmit, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
	if got.Error == nil {
		if err != nil {
			t.Fatalf("%d %s: %v", w.Code, w.Body, err)
		}
		return ""
	}
	if got.Error.Code != ap.CodeInvalidRequest {
		t.Fatalf("code %s: %s", got.Error.Code, w.Body)
	}
	return got.Error.Message
}

// --- The view of the freezer ---

func TestFreezeChecksServers(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.mustSend(t, f.jobFor(1, "web-9"))
	if check := f.read(t, "laptop", 1).Record.Payload.Plan.ServerCheck; check != nil {
		t.Errorf("checked while the rule is off: %+v", check)
	}
	f.setList(t, true, "web-1", "web-2")
	f.mustSend(t, f.jobFor(2, "web-1"))
	if check := f.read(t, "laptop", 2).Record.Payload.Plan.ServerCheck; check == nil || !slices.Equal(check.Targets[0].Names, []string{"web-1"}) {
		t.Errorf("check %+v", check)
	}
	for id, tc := range map[int]struct {
		draft ap.ApprovalDraft
		want  string
	}{
		3: {f.jobFor(3, "web-9"), ap.RefusalNotEnrolled},
		4: {func() ap.ApprovalDraft {
			draft := f.jobFor(4, "web-1")
			draft.CommandJob.Steps[0].Target.ServerAlias = "web-2"
			draft.CommandJob.Steps[0].RegistryEntryDigest = draft.CommandJob.Steps[0].Target.Digest()
			return draft
		}(), ap.RefusalNameMismatch},
	} {
		if got := refusalOf(t, f.send(t, tc.draft)); !strings.HasPrefix(got, tc.want+": ") {
			mutationEffect(t, "submit-unlisted", "request %d: %q, want %s", id, got, tc.want)
		}
		if _, err := f.db.ReadV2(context.Background(), laptopRequest(id)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("refused request %d is stored: %v", id, err)
		}
	}
	// The list of the transaction counts, not one that was read before it.
	hooked := &beforeNth{DB: f.db, hook: func() { f.removeServer(t, "web-1") }}
	hooked.n.Store(1)
	f.e.config.Store = hooked
	if got := refusalOf(t, f.send(t, f.jobFor(5, "web-1"))); !hooked.fired.Load() || !strings.HasPrefix(got, ap.RefusalNotEnrolled) {
		t.Errorf("removed right before the transaction: %q", got)
	}
	f.e.config.Store = f.db
	f.exec(t, breakList)
	if got := refusalOf(t, f.send(t, f.jobFor(6, "web-2"))); got != ap.RefuseListUnusable().Error() {
		t.Errorf("unusable list: %q", got)
	}
}

func TestTurnOnNamesApprovedOnly(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	for id, decision := range map[int]string{1: ap.VoteApprove, 2: "", 3: ap.VoteDeny} {
		f.mustSend(t, f.jobFor(id, fmt.Sprintf("old-%d", id)))
		if decision != "" {
			f.decide(t, "laptop", id, decision)
		}
	}
	f.mustSend(t, f.enrollDraft(4, true, "web-1"))
	card := f.read(t, "laptop", 4).Record.Payload.Plan.EnrollServers
	if len(card.StopsWorking) != 1 || !strings.Contains(card.StopsWorking[0], "old-1") || card.StopsMore != 0 {
		t.Errorf("stops working: %q and %d more; only old-1 was approved", card.StopsWorking, card.StopsMore)
	}
	// Without the rule nothing stops.
	f.mustSend(t, f.enrollDraft(5, false, "web-1"))
	if card := f.read(t, "laptop", 5).Record.Payload.Plan.EnrollServers; len(card.StopsWorking) != 0 {
		t.Errorf("stops working with the rule off: %q", card.StopsWorking)
	}
}

func TestEnrollCardSaysWhatEnds(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.mustSend(t, f.jobFor(1, "late")) // overdue below, though its row doesn't say so
	f.clock.Advance(ap.ValidityMin * 200)
	f.mustSend(t, f.jobFor(2, "pending"))
	f.approve(t, 3, f.jobFor(3, "approved"))
	claim := f.approve(t, 4, f.jobFor(4, "done"))
	f.claim(t, 4, claim)
	approvalHTTPResponse(t, aw.KindReport, f.do(laptopKey, "POST", aw.HostedRoot+"/"+statetest.ID(4)+"/report", reportBody(t, claim)))
	f.mustSend(t, f.jobFor(5, "denied"))
	f.decide(t, "laptop", 5, ap.VoteDeny)
	f.submitGrant(t, 6, "granted")
	f.decide(t, "laptop", 6, ap.VoteApprove)
	f.mustSend(t, f.enrollDraft(7, false, "another"))
	f.mustSend(t, f.enrollDraft(8, true, "web-1"))
	card := f.read(t, "laptop", 8).Record.Payload.Plan.EnrollServers
	names := strings.Join(slices.Sorted(slices.Values(card.EndsNames)), " ")
	if card.EndsRequests != 2 || card.EndsGrants != 1 || strings.Count(names, " ") != 2 ||
		!strings.Contains(names, "approved") || !strings.Contains(names, "granted") || !strings.Contains(names, "pending") {
		t.Errorf("ends %d requests and %d grants, for %q", card.EndsRequests, card.EndsGrants, names)
	}
}

// --- What a change ends ---

func TestSweepEndsEachKind(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	f.mustSend(t, f.jobFor(1, "web-1"))
	unsigned := f.approve(t, 2, f.jobFor(2, "web-1"))
	signed := f.approve(t, 3, f.jobFor(3, "web-1"))
	f.claim(t, 3, signed)
	f.submitGrant(t, 4, "web-1")
	f.decide(t, "laptop", 4, ap.VoteApprove)
	f.mustSend(t, f.jobFor(5, "web-2"))
	f.mustSend(t, f.jobFor(6, "web-1"))
	f.decide(t, "laptop", 6, ap.VoteDeny)
	f.reconcile(t)
	kept := [][]byte{f.read(t, "laptop", 5).RecordJSON, f.read(t, "laptop", 6).RecordJSON}
	if !f.e.grantLive(f.read(t, "laptop", 4).Record) {
		t.Fatal("no live grant")
	}
	audit := f.audited(t)
	f.removeServer(t, "web-1")
	f.reconcile(t)

	pending := f.read(t, "laptop", 1).Record.Header
	if pending.Decision == nil || pending.Decision.Status != ap.ApprovalCanceled || pending.Decision.DecidedBy != "root" {
		mutationEffect(t, "sweep-skipped", "pending: %+v", pending.Decision)
	}
	for id := 2; id <= 4; id++ {
		row := f.read(t, "laptop", id)
		byRoot := slices.ContainsFunc(row.Record.Header.Outbox, func(e ap.OutboxEvent) bool { return e.Kind == ap.EventRevoked && e.Operator == "root" })
		if row.Record.Header.RevokedAt == nil || !byRoot || f.e.grantLive(row.Record) || bytes.Contains(row.RecordJSON, []byte(approvalHTTPSignature)) {
			mutationEffect(t, "sweep-skipped", "record %d: revoked at %v, by root %v", id, row.Record.Header.RevokedAt, byRoot)
		}
	}
	for i, id := range []int{5, 6} {
		if !bytes.Equal(kept[i], f.read(t, "laptop", id).RecordJSON) {
			t.Errorf("record %d changed", id)
		}
	}
	if _, state := readServerList(t, f.db); state.SweptRevision != state.Revision {
		t.Errorf("swept %d of %d", state.SweptRevision, state.Revision)
	}
	// What the clients see.
	summary := approvalHTTPResponse(t, aw.KindGet, f.do(laptopKey, "GET", aw.HostedRoot+"/"+statetest.ID(1), nil)).Summary
	if summary.ApprovalStatus != ap.ApprovalCanceled {
		t.Errorf("pending: the client sees %s", summary.ApprovalStatus)
	}
	if got := f.claim(t, 2, unsigned); got.Status != ap.ClaimMaterializationError || got.Reason != "revoked" {
		t.Errorf("claim of the unsigned one: %+v", got)
	}
	if got := f.claim(t, 3, signed); got.Status != ap.ClaimExpired {
		t.Errorf("claim of the signed one: %+v", got)
	}
	// The row says why.
	f.flush(t)
	if rows := audit.having(statetest.ID(1), "canceled", ap.RefusalListChanged, "root"); len(rows) != 1 {
		t.Errorf("rows of the canceled one: %q in\n%s", rows, strings.Join(audit.rows, "\n"))
	}
}

func TestSweepKeepsEnrollments(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1")
	f.mustSend(t, f.enrollDraft(1, false, "web-2"))
	before := f.read(t, "laptop", 1).RecordJSON
	f.removeServer(t, "web-1")
	f.reconcile(t)
	if !bytes.Equal(before, f.read(t, "laptop", 1).RecordJSON) {
		t.Fatal("the enrollment changed")
	}
	if answer, err := f.tap(t, "operator", 1, ap.VoteApprove); err != nil || answer.Enrollment == nil || answer.Enrollment.State != ap.EnrollApplied {
		t.Fatalf("the tap: %+v, %v", answer.Enrollment, err)
	}
}

// The checks at the claim protect without the worker.
func TestClaimEndsStaleFirst(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	unsigned := f.approve(t, 1, f.jobFor(1, "web-1"))
	signed := f.approve(t, 2, f.jobFor(2, "web-1"))
	other := f.approve(t, 3, f.jobFor(3, "web-2"))
	if got := f.claim(t, 2, signed); len(got.Signatures) != 1 {
		t.Fatalf("claim: %+v", got)
	}
	f.removeServer(t, "web-1")
	f.e.config.Minter = approvalMintFunc(func(_ context.Context, plan ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
		if plan.RequestID != statetest.ID(3) {
			t.Errorf("signed %s", plan.RequestID)
		}
		return []string{approvalHTTPSignature}, nil
	})
	for id, tc := range map[int]struct {
		claim ap.Claim
		want  aw.ClaimAnswer
	}{
		1: {unsigned, aw.ClaimAnswer{Status: ap.ClaimMaterializationError, Reason: "revoked"}},
		2: {signed, aw.ClaimAnswer{Status: ap.ClaimExpired}},
	} {
		w := f.sendClaim(t, id, tc.claim)
		f.requireNoSignature(t, id, w)
		got := approvalHTTPResponse(t, aw.KindClaim, w).Claim
		if got.Status != tc.want.Status || got.Reason != tc.want.Reason || f.read(t, "laptop", id).Record.Header.RevokedAt == nil {
			t.Errorf("claim %d: %+v, want %+v", id, got, tc.want)
		}
	}
	if got := f.claim(t, 3, other); len(got.Signatures) != 1 {
		t.Errorf("the server that is still listed: %+v", got)
	}
}

// An async job waits while the list can't be read, and runs after the repair.
func TestUnusableListEndsNothing(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1")
	first := f.approve(t, 1, f.jobFor(1, "web-1"))
	repeat := f.approve(t, 2, f.jobFor(2, "web-1"))
	f.claim(t, 2, repeat)
	f.setList(t, true, "web-1", "web-2") // a sweep is due
	f.exec(t, breakList)
	before := [][]byte{f.read(t, "laptop", 1).RecordJSON, f.read(t, "laptop", 2).RecordJSON}
	var log bytes.Buffer
	f.e.config.Logger.SetOutput(&log)
	for range 3 {
		if err := f.e.reconcile(context.Background()); err != nil {
			t.Errorf("the worker: %v", err)
		}
	}
	if n := strings.Count(log.String(), "nothing is signed until this is repaired"); n != 1 {
		t.Errorf("the cause is logged %d times:\n%s", n, log.String())
	}
	for id, claim := range map[int]ap.Claim{1: first, 2: repeat} {
		w := f.sendClaim(t, id, claim)
		if strings.Contains(w.Body.String(), approvalHTTPSignature) {
			mutationEffect(t, "unusable-list-signs", "claim %d: %s", id, w.Body)
		}
		approvalHTTPError(t, w, ap.CodeLifecycleUnavailable)
		if !bytes.Equal(before[id-1], f.read(t, "laptop", id).RecordJSON) {
			t.Errorf("record %d changed", id)
		}
	}
	f.exec(t, repairList)
	f.reconcile(t)
	for id, claim := range map[int]ap.Claim{1: first, 2: repeat} {
		if got := f.claim(t, id, claim); len(got.Signatures) != 1 {
			t.Errorf("claim %d after the repair: %+v", id, got)
		}
	}
	if _, state := readServerList(t, f.db); state.SweptRevision != state.Revision {
		t.Errorf("swept %d of %d", state.SweptRevision, state.Revision)
	}
}

// --- The audit ---

// listAudit keeps every row it gets, in JSON.
type listAudit struct{ rows []string }

func (a *listAudit) add(row any) error {
	line, err := json.Marshal(row)
	a.rows = append(a.rows, string(line))
	return err
}
func (a *listAudit) Call(_ context.Context, row signerkit.AuditCall) error       { return a.add(row) }
func (a *listAudit) Verdict(_ context.Context, row signerkit.AuditVerdict) error { return a.add(row) }

// having returns the rows that have every one of parts.
func (a *listAudit) having(parts ...string) []string {
	return slices.DeleteFunc(slices.Clone(a.rows), func(row string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(row, part) })
	})
}

// audited sends every audit row of f to the returned listAudit.
func (f machineFixture) audited(t *testing.T) *listAudit {
	t.Helper()
	audit := &listAudit{}
	f.e.config.AuditSink = audit
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	f.s.Signer, f.s.Human.Engine.Core = core, core
	return audit
}

func (f machineFixture) flush(t *testing.T) {
	t.Helper()
	if f.e.flushPass(context.Background()) {
		t.Fatal("the audit rows can't be handed over")
	}
}

func TestServerAuditRows(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	audit := f.audited(t)
	f.mustSend(t, f.enrollDraft(1, true, "web-1"))
	f.mustSend(t, f.enrollDraft(2, true, "web-1")) // the first one changes what it does
	for _, id := range []int{1, 2} {
		if _, err := f.tap(t, "operator", id, ap.VoteApprove); err != nil {
			t.Fatal(err)
		}
	}
	f.mustSend(t, f.jobFor(3, "web-1"))
	f.removeServer(t, "web-1")
	f.reconcile(t)
	f.flush(t)
	entry := listEntry("web-1")
	for what, parts := range map[string][]string{
		"approved":     {statetest.ID(1), `"approval-decision`, "operator"},
		"applied":      {statetest.ID(1), `"approval-enroll{applied}"`},
		"list changed": {statetest.ID(2), `"approval-enroll{list_changed}"`},
		"removed":      {`"approval-server_removed{web-1}"`, `"root"`, entry.Account, entry.Fingerprints[0]},
		"ended":        {statetest.ID(3), "canceled", `root`, ap.RefusalListChanged},
	} {
		if rows := audit.having(parts...); len(rows) != 1 {
			t.Errorf("%s: %d rows in\n%s", what, len(rows), strings.Join(audit.rows, "\n"))
		}
	}
	if left := outboxRows(t, f.db); len(left) != 0 {
		t.Errorf("not handed over: %v", left)
	}
	// Evidence that can't be read is handed over too, and says so.
	f.exec(t, `INSERT INTO legacy_expiry_outbox(event_key,request_id,resolved_at,evidence) VALUES ('server-removed:9','',1,'{}')`)
	f.flush(t)
	if rows := audit.having(`"approval-server_removed"`, "evidence_malformed", "server-removed:9"); len(rows) != 1 {
		t.Errorf("malformed: %q", rows)
	}
}

func TestRefusalAuditNamesReason(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.putV1(t, "v1", "laptop", laptopKey)
	f.setList(t, true, "web-1", "web-2")
	audit := f.audited(t)
	mismatch := f.jobFor(2, "web-1")
	mismatch.CommandJob.Steps[0].Target.ServerAlias = "web-2"
	mismatch.CommandJob.Steps[0].RegistryEntryDigest = mismatch.CommandJob.Steps[0].Target.Digest()
	for _, tc := range []struct {
		what, want string
		send       func() *httptest.ResponseRecorder
	}{
		{"submit of an unknown server", "approval-refused{server_not_enrolled}", func() *httptest.ResponseRecorder { return f.send(t, f.jobFor(1, "web-9")) }},
		{"submit under a wrong name", "approval-refused{server_name_mismatch}", func() *httptest.ResponseRecorder { return f.send(t, mismatch) }},
		{"/v1/sign", "approval-refused{client_too_old}", func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", "/v1/sign", []byte(v1Body)) }},
	} {
		audit.rows = nil
		w := tc.send()
		if w.Code != 400 || len(audit.rows) != 1 || len(audit.having(`"`+tc.want+`"`, `"laptop"`)) != 1 {
			mutationEffect(t, "refusal-not-audited", "%s: %d %s with the rows %q, want %q", tc.what, w.Code, w.Body, audit.rows, tc.want)
		}
	}
	audit.rows = nil
	requireAnswer(t, "v1 vote", f.voteV1(t, "operator", "approve", "v1"), 409, "server list changed")
	if rows := audit.having(`"v1"`, "vote_refused{server_list_changed}", `"operator"`); len(rows) != 1 {
		t.Errorf("v1 vote: %q", audit.rows)
	}
}

// --- Changing the list ---

// Whatever fails, the vote, its outcome and the list change together or not at
// all.
func TestHostedEnrollSameTransaction(t *testing.T) {
	t.Parallel()
	fail := func(event, table string) string {
		return `CREATE TRIGGER fault BEFORE ` + event + ` ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'injected'); END`
	}
	for name, fault := range map[string]string{
		"delete a server":   fail("DELETE", "servers"),
		"delete a host key": fail("DELETE", "server_host_keys"),
		"insert a server":   fail("INSERT", "servers"),
		"insert a host key": fail("INSERT", "server_host_keys"),
		"list state":        fail("UPDATE", "server_list_state"),
		"record":            fail("UPDATE", "approvals_v2"),
		"commit":            "",
	} {
		for _, quorum := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s, quorum %d", name, quorum), func(t *testing.T) {
				t.Parallel()
				f := newListFixture(t)
				f.e.config.RequiredApprovals = quorum
				f.setList(t, false, "web-1")
				draft := f.enrollDraft(1, true, "web-1", "web-2")
				draft.EnrollServers.Servers[0].ReadOnly = true
				f.mustSend(t, draft)
				wantBy := "operator"
				if quorum == 2 {
					if answer, err := f.tap(t, "first", 1, ap.VoteApprove); err != nil || answer.Enrollment != nil {
						t.Fatalf("first of two: %+v, %v", answer.Enrollment, err)
					}
				}
				list, state := readServerList(t, f.db)
				record := f.read(t, "laptop", 1).RecordJSON
				if fault == "" {
					commit := f.e.commit
					f.e.commit = func(tx *sql.Tx) error { return errors.New("injected") }
					defer func() { f.e.commit = commit }()
					if _, err := f.tap(t, "operator", 1, ap.VoteApprove); err == nil {
						t.Fatal("the fault wasn't reached")
					}
					f.e.commit = commit
				} else {
					f.exec(t, fault)
					if _, err := f.tap(t, "operator", 1, ap.VoteApprove); err == nil {
						t.Fatal("the fault wasn't reached")
					}
					f.exec(t, `DROP TRIGGER fault`)
				}
				afterList, afterState := readServerList(t, f.db)
				if fmt.Sprint(list, state) != fmt.Sprint(afterList, afterState) || !bytes.Equal(record, f.read(t, "laptop", 1).RecordJSON) {
					mutationEffect(t, "enroll-torn", "after a failed vote: list %+v %+v", afterList, afterState)
				}
				answer, err := f.tap(t, "operator", 1, ap.VoteApprove)
				if err != nil || answer.Enrollment == nil || answer.Enrollment.State != ap.EnrollApplied {
					t.Fatalf("the next tap: %+v, %v", answer.Enrollment, err)
				}
				header := f.read(t, "laptop", 1).Record.Header
				afterList, afterState = readServerList(t, f.db)
				if header.Decision == nil || header.Enrollment == nil || header.Enrollment.State != ap.EnrollApplied ||
					!afterList.On || len(afterList.Entries) != 2 || !afterList.Entries[0].ReadOnly ||
					afterState.Revision != state.Revision+1 || afterState.ChangedBy != wantBy {
					t.Errorf("outcome %+v, list %+v %+v", header.Enrollment, afterList, afterState)
				}
			})
		}
	}
}

// Between a revoke and the worker's next pass the request is still open. A vote
// must not let the revoked machine change the list then.
func TestVoteAfterRevoke(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, false, "web-1")
	f.mustSend(t, f.enrollDraft(1, true, "web-1", "web-2"))
	list, state := readServerList(t, f.db)
	f.revoke(t, "laptop")
	for _, decision := range []string{ap.VoteApprove, ap.VoteDeny} {
		if answer, err := f.tap(t, "operator", 1, decision); !errors.Is(err, store.ErrClientRevoked) {
			mutationEffect(t, "enroll-vote-after-revoke", "%s: %+v, %v", decision, answer.Enrollment, err)
		}
	}
	afterList, afterState := readServerList(t, f.db)
	if fmt.Sprint(list, state) != fmt.Sprint(afterList, afterState) || f.read(t, "laptop", 1).Record.Header.Decision != nil {
		t.Errorf("the vote counted: list %+v %+v", afterList, afterState)
	}
	w := httptest.NewRecorder()
	if !f.s.Human.voteV2Error(w, store.ErrClientRevoked, "") || w.Code != 409 || !strings.Contains(w.Body.String(), "the machine that asked was revoked") {
		t.Errorf("answer %d %s", w.Code, w.Body)
	}
	if err := f.e.endRevokedClients(context.Background()); err != nil || f.read(t, "laptop", 1).Record.Header.Decision == nil {
		t.Errorf("the worker's pass: %v", err)
	}
}

// An approved enrollment has nothing left to do. If it counted as open, a
// machine that enrolls its servers one by one would shut itself out for good.
func TestApprovedEnrollmentsAreNotOpen(t *testing.T) {
	t.Parallel()
	// accepted sends one request of each kind and plane.
	accepted := func(t *testing.T, what string, f machineFixture, id int) {
		t.Helper()
		for kind, draft := range map[string]ap.ApprovalDraft{"job": f.jobFor(id, "web-1"), "enrollment": f.enrollDraft(id+1, false, fmt.Sprintf("web-%d", id+1))} {
			if w := f.send(t, draft); w.Code != 200 {
				t.Errorf("%s, %s: %d %s", what, kind, w.Code, w.Body)
			}
		}
		if w := f.do(laptopKey, "POST", "/v1/sign", []byte(v1Body)); w.Code != 202 {
			t.Errorf("%s, v1: %d %s", what, w.Code, w.Body)
		}
	}
	enroll := func(t *testing.T, f machineFixture, n int) {
		t.Helper()
		for id := 1; id <= n; id++ {
			f.approve(t, id, f.enrollDraft(id, false, fmt.Sprintf("web-%d", id)))
		}
	}
	t.Run("open requests", func(t *testing.T) {
		t.Parallel()
		f := newListFixture(t)
		enroll(t, f, 100)
		accepted(t, "100 of one machine", f, 101)
		clients, err := f.db.ListMachineClients(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, client := range clients {
			if client.ID == "laptop" && client.Open != 3 {
				t.Errorf("MUTATION-EFFECT enrollments-count-as-open\nthe clients page counts %d open requests, want 3", client.Open)
			}
		}
		// The same rows under ten more names are over 1000 in total.
		const columns = `sub_principal,request_id,record_json,decision_status,decided_at,mint_state,claim_count,audited_complete,shed,payload_bytes,submit_not_after,created_at,request_expires_at,view_status,class,next_due_at,record_handle`
		f.exec(t, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<10)
 INSERT INTO approvals_v2(client_id,`+columns+`) SELECT 'machine-'||x,`+columns+` FROM approvals_v2, n WHERE decision_status='approved'`)
		accepted(t, "1100 of all machines", f, 103)
	})
	t.Run("rows", func(t *testing.T) {
		t.Parallel()
		f := newListFixture(t)
		f.e.config.MaxFullRows = 8 // a share of 4
		enroll(t, f, 9)
		accepted(t, "past the ceiling", f, 10)
		f.requireRows(t, "", "01s 02s 03s 04s 05s 06s 07s 08f 09f 10f 11f")
		if open, err := f.db.OpenOfRevokedClients(context.Background(), 100); err != nil || len(open) != 0 {
			t.Errorf("open of revoked clients: %+v, %v", open, err)
		}
		f.revoke(t, "laptop")
		if open, err := f.db.OpenOfRevokedClients(context.Background(), 100); err != nil || len(open) != 3 {
			t.Errorf("a revoke ends %+v, %v; want the job, the enrollment and the v1 request", open, err)
		}
	})
}

func TestHostedEnrollUncertainCommit(t *testing.T) {
	t.Parallel()
	for _, lands := range []bool{false, true} {
		t.Run(fmt.Sprintf("lands %v", lands), func(t *testing.T) {
			t.Parallel()
			f := newListFixture(t)
			f.mustSend(t, f.enrollDraft(1, true, "web-1"))
			commit := f.e.commit
			f.e.commit = func(tx *sql.Tx) error {
				if lands {
					if err := commit(tx); err != nil {
						return err
					}
				}
				return approvalBusy(5)
			}
			_, err := f.tap(t, "operator", 1, ap.VoteApprove)
			requireApprovalCode(t, err, ap.CodeStorageUncertain)
			f.e.commit = commit
			list, _ := readServerList(t, f.db)
			header := f.read(t, "laptop", 1).Record.Header
			applied := header.Enrollment != nil && header.Enrollment.State == ap.EnrollApplied
			if approved := header.Decision != nil; approved != lands || applied != lands || list.On != lands || (len(list.Entries) == 1) != lands {
				mutationEffect(t, "enroll-torn", "approved %v, outcome %+v, list %+v", approved, header.Enrollment, list)
			}
			// The page asks again and learns the outcome.
			w := f.voteV2(t, "operator", "approve", "laptop", 1)
			if lands != (w.Code != 200) {
				t.Errorf("the vote again: %d %s", w.Code, w.Body)
			}
			row := f.read(t, "laptop", 1)
			if got := f.uiField(t, "/ui/v2/request/"+row.RecordHandle, "enrollment", "state"); got != `"applied"` {
				t.Errorf("the page shows %s", got)
			}
			if list, state := readServerList(t, f.db); !list.On || state.Revision != 1 {
				t.Errorf("list %+v %+v", list, state)
			}
		})
	}
}

func TestHostedSweepResumes(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1")
	for id := 1; id <= 3; id++ {
		f.mustSend(t, f.jobFor(id, "web-1"))
	}
	f.reconcile(t)
	f.removeServer(t, "web-1")
	f.e.config.Store = failingGet{f.db, statetest.ID(2)}
	if err := f.e.reconcile(context.Background()); err == nil {
		t.Error("the failure isn't reported")
	}
	for id, ended := range map[int]bool{1: true, 2: false, 3: true} {
		if got := f.read(t, "laptop", id).Record.Header.Decision != nil; got != ended {
			t.Errorf("record %d ended: %v", id, got)
		}
	}
	if _, state := readServerList(t, f.db); state.SweptRevision == state.Revision {
		mutationEffect(t, "sweep-forgotten", "marked as swept with an open record left")
	}
	// Another process, after a restart, without the one that changed the list.
	other := listEngine(t, f.db, f.clock)
	if err := other.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if decision := f.read(t, "laptop", 2).Record.Header.Decision; decision == nil || decision.DecidedBy != "root" {
		t.Errorf("after the restart: %+v", decision)
	}
	if _, state := readServerList(t, f.db); state.SweptRevision != state.Revision {
		t.Errorf("swept %d of %d", state.SweptRevision, state.Revision)
	}
}

type hookedOpenV2 struct {
	*sqlitestore.DB
	before func()
	after  func()
}

func (s *hookedOpenV2) EachOpenV2(ctx context.Context, visit func(*sqlitestore.V2Row)) (int, error) {
	if s.before != nil {
		fn := s.before
		s.before = nil
		fn()
	}
	unreadable, err := s.DB.EachOpenV2(ctx, visit)
	if s.after != nil {
		fn := s.after
		s.after = nil
		fn()
	}
	return unreadable, err
}

// A request submitted during a sweep for a newly listed server must not be
// judged by a list read before the open records.
func TestSweepJudgesRecordsByLaterList(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	f.mustSend(t, f.jobFor(1, "web-1"))
	f.removeServer(t, "web-1")
	f.e.config.Store = &hookedOpenV2{DB: f.db, before: func() {
		f.setList(t, true, "web-2", "web-3")
		f.mustSend(t, f.jobFor(2, "web-3"))
	}}
	f.reconcile(t)
	if d := f.read(t, "laptop", 1).Record.Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
		t.Fatalf("removed server request: %+v", d)
	}
	if d := f.read(t, "laptop", 2).Record.Header.Decision; d != nil {
		mutationEffect(t, "sweep-cancels-newer-request", "newer request ended: %+v", d)
	}
}

// A sweep marks only the revision read before the scan, so a removal that lands
// after the scan is swept on the next pass.
func TestSweepDoesNotSkipConcurrentRemoval(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	f.mustSend(t, f.jobFor(1, "web-1"))
	f.removeServer(t, "web-1")
	f.e.config.Store = &hookedOpenV2{DB: f.db, after: func() {
		f.mustSend(t, f.jobFor(2, "web-2"))
		f.removeServer(t, "web-2")
	}}
	f.reconcile(t)
	f.e.config.Store = f.db
	f.reconcile(t)
	if d := f.read(t, "laptop", 2).Record.Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
		mutationEffect(t, "sweep-skips-concurrent-removal", "concurrently removed server request stayed open: %+v", d)
	}
}

// One record that can't be read holds up neither the sweep nor what comes
// before it, and the error is still reported.
func TestSweepPassesDamagedDueRecord(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	f.mustSend(t, f.jobFor(1, "web-1"))
	f.mustSend(t, f.jobFor(2, "web-1"))
	f.add(t, "old", "key-old", "other")
	f.submitV2(t, "key-old", "", 3)
	f.putV1(t, "v1", "laptop", laptopKey)
	f.reconcile(t)
	f.exec(t, fmt.Sprintf(`UPDATE approvals_v2 SET record_json = '{}', next_due_at = 1 WHERE request_id = '%s'`, statetest.ID(1)))
	f.removeServer(t, "web-1")
	f.revoke(t, "old")
	var coded *ap.CodeError
	if err := f.e.reconcile(context.Background()); !errors.As(err, &coded) || coded.Code != ap.CodeRecordCorrupt {
		t.Errorf("the damaged record isn't reported: %v", err)
	}
	if decision := f.read(t, "laptop", 2).Record.Header.Decision; decision == nil || decision.Status != ap.ApprovalCanceled {
		t.Errorf("the other request for the removed server: %+v", decision)
	}
	if decision := f.read(t, "old", 3).Record.Header.Decision; decision == nil || decision.Status != ap.ApprovalCanceled {
		t.Errorf("the request of the revoked machine: %+v", decision)
	}
	if row := f.v1(t, "v1"); row.Status != store.StatusDenied {
		t.Errorf("the v1 request: %+v", row)
	}
	if _, state := readServerList(t, f.db); state.SweptRevision != state.Revision {
		t.Errorf("swept %d of %d", state.SweptRevision, state.Revision)
	}
}

func listEngine(t *testing.T, db *sqlitestore.DB, clock *elapsedtest.Fake) *ApprovalV2Engine {
	t.Helper()
	e, err := NewApprovalV2Engine(ApprovalV2Config{Store: db, MachineClients: db, LegacyStore: db, Clock: clock, Freezer: listFreezer(), SnapshotBuilder: approvalTestSnapshot{}})
	if err != nil {
		t.Fatal(err)
	}
	approvalWorkerSink(e)
	return e
}

// secondProcess is a server with its own connection to f's database.
func (f machineFixture) secondProcess(t *testing.T) machineFixture {
	t.Helper()
	tx, err := f.db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var path string
	err = tx.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path)
	tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	other := machineFixture{e: listEngine(t, db, f.clock), db: db, clock: f.clock}
	other.serve(t, clientKey)
	return other
}

func TestTwoProcessesOneList(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	other := f.secondProcess(t)
	f.mustSend(t, f.enrollDraft(1, true, "web-1"))
	if _, err := f.tap(t, "operator", 1, ap.VoteApprove); err != nil {
		t.Fatal(err)
	}
	if got := refusalOf(t, other.send(t, other.jobFor(2, "web-9"))); !strings.HasPrefix(got, ap.RefusalNotEnrolled) {
		t.Errorf("the other process takes an unknown server: %q", got)
	}
	claim := other.approve(t, 3, other.jobFor(3, "web-1"))
	f.removeServer(t, "web-1")
	w := other.sendClaim(t, 3, claim)
	other.requireNoSignature(t, 3, w)
	if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; got.Status != ap.ClaimMaterializationError {
		t.Errorf("claim: %+v", got)
	}
	// Either worker may do the sweep; the second one finds nothing left.
	other.reconcile(t)
	f.reconcile(t)
	if _, state := readServerList(t, f.db); state.Revision != 2 || state.SweptRevision != 2 {
		t.Errorf("%+v", state)
	}
}
