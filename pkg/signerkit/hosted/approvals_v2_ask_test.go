package hosted

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const askTarget = aw.HostedRoot + "/ask"

// newAskFixture is a signer whose list is in force, with web-1, web-2 and the
// read-only mirror on it.
func newAskFixture(t *testing.T) machineFixture {
	t.Helper()
	f := newListFixture(t)
	f.e.config.SnapshotBuilder = ordinarySnapshot{}
	mirror := listEntry("mirror")
	mirror.ReadOnly = true
	f.saveList(t, serverlist.List{On: true, Entries: []ap.ServerEntry{mirror, listEntry("web-1"), listEntry("web-2")}})
	return f
}

func (f machineFixture) askFor(id int, server, command string) aw.Ask {
	return aw.Ask{RequestID: statetest.ID(id), ClaimTokenHash: ap.ClaimTokenHash(statetest.Token(statetest.ID(id))),
		Server: server, Command: command, Reason: "load new config", SubmitNotAfter: f.clock.Wall().Add(5 * time.Minute)}
}

func (f machineFixture) sendAsk(t *testing.T, key, sub string, ask aw.Ask) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(key, "POST", askTarget, approvalHTTPBody(t, aw.HostedAskBody{ApprovalProto: 1, RequesterSub: sub, Ask: ask}))
}

func (f machineFixture) mustAsk(t *testing.T, ask aw.Ask) ap.AskState {
	t.Helper()
	return askState(t, aw.KindAsk, f.sendAsk(t, laptopKey, "", ask))
}

func askState(t *testing.T, kind string, w *httptest.ResponseRecorder) ap.AskState {
	t.Helper()
	return *approvalHTTPResponse(t, kind, w).Ask
}

func (f machineFixture) sendCancel(t *testing.T, key, sub string, id int, token [32]byte) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(key, "POST", aw.HostedRoot+"/"+statetest.ID(id)+"/cancel",
		approvalHTTPBody(t, aw.HostedCancelAskBody{ApprovalProto: 1, RequesterSub: sub, ClaimToken: hex.EncodeToString(token[:])}))
}

func (f machineFixture) mustCancel(t *testing.T, id int) ap.AskState {
	t.Helper()
	return askState(t, aw.KindCancelAsk, f.sendCancel(t, laptopKey, "", id, statetest.Token(statetest.ID(id))))
}

// askError is the code of a refused ask, and its refusal's name if it has one.
func askError(t *testing.T, w *httptest.ResponseRecorder) (ap.Code, string) {
	t.Helper()
	got, err := aw.ClassifyHostedResponse(aw.KindAsk, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
	if got.Error == nil {
		if err != nil {
			t.Fatalf("%d %s: %v", w.Code, w.Body, err)
		}
		return "", ""
	}
	name, _ := ap.ParseRefusal(got.Error.Message)
	return got.Error.Code, name
}

func wantState(t *testing.T, got ap.AskState, want ap.AskStatus, until time.Time) {
	t.Helper()
	if got.State != want || until.IsZero() != (got.Until == nil) || got.Until != nil && !got.Until.Equal(until) {
		mutationEffect(t, "ask-state", "%+v until %v, want %s until %v", got, got.Until, want, until)
	}
}

func (f machineFixture) countRows(t *testing.T) int64 {
	t.Helper()
	tx, err := f.db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	counts, err := f.db.CountV2(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	return counts.All
}

// The server comes from the list, and the same ask sent again is the same
// request, whatever happened since.
func TestHostedAsk(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	ask := f.askFor(1, "WEB-1", "systemctl restart nginx")
	got := f.mustAsk(t, ask)
	wantState(t, got, ap.AskWaiting, f.clock.Wall().Add(time.Hour))
	if got.RequestID != ask.RequestID || got.Server != "web-1" || got.Account != "deploy" {
		t.Errorf("%+v", got)
	}
	plan := f.read(t, "laptop", 1).Record.Payload.Plan
	entry, target := listEntry("web-1"), plan.CommandJob.Steps[0].Target
	if target.ServerAlias != entry.Name || target.ResolvedHost != entry.Host || target.ResolvedUser != entry.Account || target.TrustedHostFingerprint != entry.Fingerprints[0] {
		t.Errorf("target %+v", target)
	}
	if plan.Coordinator != ap.CoordinatorAgent || !plan.MintAtPickup || plan.ServerCheck == nil {
		t.Errorf("plan %+v", plan)
	}

	again := func(want ap.AskStatus, until time.Time) {
		t.Helper()
		w := f.sendAsk(t, laptopKey, "", ask)
		if code, name := askError(t, w); code != "" {
			mutationEffect(t, "ask-again-refused", "%s %s", code, name)
		}
		wantState(t, askState(t, aw.KindAsk, w), want, until)
		if n := f.countRows(t); n != 1 {
			t.Fatalf("%d records", n)
		}
	}
	f.clock.Advance(10 * time.Minute) // past submit_not_after
	again(ap.AskWaiting, statetest.T0.Add(time.Hour))
	conflict := func(name string, change func(*aw.Ask)) {
		t.Helper()
		other := ask
		change(&other)
		if code, refusal := askError(t, f.sendAsk(t, laptopKey, "", other)); code != ap.CodeConflict {
			mutationEffect(t, "another-ask-under-the-id", "%s: %q %q", name, code, refusal)
		}
	}
	conflict("another command", func(a *aw.Ask) { a.Command = "true" })
	conflict("another reason", func(a *aw.Ask) { a.Reason = "another" })
	conflict("another ticket", func(a *aw.Ask) { a.ClaimTokenHash = strings.Repeat("a", 64) })
	conflict("another server", func(a *aw.Ask) { a.Server = "web-2" })
	claim := f.decide(t, "laptop", 1, ap.VoteApprove)
	again(ap.AskApproved, f.clock.Wall().Add(15*time.Minute))
	f.clock.Advance(14 * time.Minute)
	if got := f.claim(t, 1, claim); len(got.Signatures) != 1 {
		t.Fatalf("claim: %+v", got)
	}
	ends := f.clock.Wall().Add(90 * time.Second)
	again(ap.AskPickedUp, ends)
	f.setList(t, true, "web-2")
	again(ap.AskPickedUp, ends)
	f.exec(t, breakList)
	again(ap.AskPickedUp, ends)
	f.exec(t, repairList)
	conflict("an unknown server", func(a *aw.Ask) { a.Server = "web-3" })

	f.setList(t, true, "web-1")
	f.clock.Advance(time.Hour)
	f.reconcile(t)
	f.flush(t)
	if _, _, err := f.e.mutate(context.Background(), laptopRequest(1), ap.ShedRecord{Pressure: true}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "laptop", 1).Record.Payload != nil {
		t.Fatal("not shed")
	}
	again(ap.AskPickedUp, ends)
	// Only the ticket is left to compare.
	f.setList(t, true, "web-2")
	again(ap.AskPickedUp, ends)
	conflict("another ticket after the shed", func(a *aw.Ask) { a.ClaimTokenHash = strings.Repeat("a", 64) })
}

func TestHostedAskRefusals(t *testing.T) {
	t.Parallel()
	const restart = "systemctl restart nginx"
	for name, c := range map[string]struct {
		prepare         func(*testing.T, machineFixture)
		server, command string
		late            time.Duration
		code            ap.Code
		refusal         string
	}{
		"list off":          {func(t *testing.T, f machineFixture) { f.setList(t, false, "web-1") }, "web-1", restart, 0, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"unknown name":      {nil, "web1", restart, 0, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"address as name":   {nil, "web-1.example.net", restart, 0, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"read-only":         {nil, "mirror", restart, 0, ap.CodeInvalidRequest, ap.RefusalServerReadOnly},
		"unusable list":     {func(t *testing.T, f machineFixture) { f.exec(t, breakList) }, "web-1", restart, 0, ap.CodeInvalidRequest, ap.RefusalListUnusable},
		"secret":            {nil, "web-1", `APP_TOKEN="$(reboot)" true`, 0, ap.CodeInvalidRequest, ap.RefusalRequestSecret},
		"gate's own verb":   {nil, "web-1", "SSHGATE_REVOKE", 0, ap.CodeReservedVerb, ""},
		"late":              {nil, "web-1", restart, 6 * time.Minute, ap.CodeSubmitWindowClosed, ""},
		"removed meanwhile": {beforeAsk(func(t *testing.T, f machineFixture) { f.removeServer(t, "web-1") }), "web-1", restart, 0, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"read-only meanwhile": {beforeAsk(func(t *testing.T, f machineFixture) {
			entry := listEntry("web-1")
			entry.ReadOnly = true
			f.saveList(t, serverlist.List{On: true, Entries: []ap.ServerEntry{entry}})
		}), "web-1", restart, 0, ap.CodeInvalidRequest, ap.RefusalServerReadOnly},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAskFixture(t)
			audit := f.audited(t)
			if c.prepare != nil {
				c.prepare(t, f)
			}
			ask := f.askFor(1, c.server, c.command)
			f.clock.Advance(c.late)
			code, refusal := askError(t, f.sendAsk(t, laptopKey, "", ask))
			if code != c.code || refusal != c.refusal {
				mutationEffect(t, "ask-not-refused", "%q %q, want %q %q", code, refusal, c.code, c.refusal)
			}
			if _, err := f.db.ReadV2(context.Background(), laptopRequest(1)); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("stored: %v", err)
			}
			if rows := audit.having(`"approval-refused{`+c.refusal+`}"`, `"laptop"`, ask.RequestID); c.refusal != "" && len(rows) != 1 {
				mutationEffect(t, "ask-refusal-not-audited", "%q", audit.rows)
			}
		})
	}
}

// beforeAsk makes change right before the transaction that stores the next ask,
// the last one of an ask.
func beforeAsk(change func(*testing.T, machineFixture)) func(*testing.T, machineFixture) {
	return func(t *testing.T, f machineFixture) {
		t.Helper()
		hooked := &beforeNth{DB: f.db, hook: func() { change(t, f) }}
		f.e.config.Store = hooked
		askState(t, aw.KindAsk, f.sendAsk(t, laptopKey, "local-uid:99", f.askFor(99, "web-2", "true")))
		hooked.n.Store(-hooked.n.Load())
	}
}

// A change of the list ends an ask, before the approval and after it.
func TestHostedAskEndsWithTheList(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	waiting, approved, other := f.askFor(1, "web-1", "true"), f.askFor(2, "web-1", "true"), f.askFor(3, "web-2", "true")
	for _, ask := range []aw.Ask{waiting, approved, other} {
		f.mustAsk(t, ask)
	}
	claim := f.decide(t, "laptop", 2, ap.VoteApprove)
	f.removeServer(t, "web-1")
	w := f.sendClaim(t, 2, claim)
	f.requireNoSignature(t, 2, w)
	if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; got.Status != ap.ClaimMaterializationError || got.Reason != ap.MintReasonRevoked {
		t.Errorf("claim: %+v", got)
	}
	f.reconcile(t)
	wantState(t, f.mustAsk(t, waiting), ap.AskCanceled, time.Time{})
	wantState(t, f.mustAsk(t, approved), ap.AskRevoked, time.Time{})
	wantState(t, f.mustAsk(t, other), ap.AskWaiting, f.clock.Wall().Add(time.Hour))
}

// For everyone else an ask doesn't exist, also for who has its ticket.
func TestHostedAskOwners(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	askState(t, aw.KindAsk, f.sendAsk(t, laptopKey, "local-uid:1", f.askFor(1, "web-1", "true")))
	key := sqlitestore.V2Key{ClientID: "laptop", SubPrincipal: "local-uid:1", RequestID: statetest.ID(1)}
	before, err := f.db.ReadV2(context.Background(), key)
	if err != nil {
		mutationEffect(t, "ask-of-another-login", "not stored for the login that asked: %v", err)
	}
	token := statetest.Token(statetest.ID(1))
	for name, c := range map[string]struct{ key, sub string }{
		"another machine": {clientKey, "local-uid:1"},
		"another login":   {laptopKey, "local-uid:2"},
		"no login":        {laptopKey, ""},
	} {
		for what, w := range map[string]*httptest.ResponseRecorder{
			"wait": f.do(c.key, "POST", aw.HostedRoot+"/wait", approvalHTTPBody(t, aw.HostedWaitBody{ApprovalProto: 1, RequesterSub: c.sub, RequestIDs: []string{statetest.ID(1)}})),
			"claim": f.do(c.key, "POST", aw.HostedRoot+"/"+statetest.ID(1)+"/claim", approvalHTTPBody(t, aw.HostedClaimBody{ApprovalProto: 1, RequesterSub: c.sub,
				ClaimToken: hex.EncodeToString(token[:]), PlanHash: before.Record.Header.PlanHash})),
			"cancel": f.sendCancel(t, c.key, c.sub, 1, token),
		} {
			if w.Code != 404 {
				mutationEffect(t, "ask-of-another-login", "%s of %s: %d %s", what, name, w.Code, w.Body)
			}
			approvalHTTPError(t, w, ap.CodeNotFound)
		}
	}
	after, err := f.db.ReadV2(context.Background(), key)
	if err != nil || !bytes.Equal(before.RecordJSON, after.RecordJSON) {
		t.Errorf("the record changed: %v", err)
	}
	if w := f.sendCancel(t, laptopKey, "local-uid:1", 1, token); w.Code != 200 {
		mutationEffect(t, "ask-lost-by-its-login", "%d %s", w.Code, w.Body)
	}
}

func TestHostedCancelAsk(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	now := f.clock.Wall()
	for id := 1; id <= 3; id++ {
		f.mustAsk(t, f.askFor(id, "web-1", "true"))
	}
	approved := f.decide(t, "laptop", 2, ap.VoteApprove)
	pickedUp := f.decide(t, "laptop", 3, ap.VoteApprove)
	f.claim(t, 3, pickedUp)
	for id := 1; id <= 3; id++ {
		w := f.sendCancel(t, laptopKey, "", id, statetest.Token("another"))
		if w.Code == 200 {
			mutationEffect(t, "ask-canceled-without-its-ticket", "%s", w.Body)
		}
		approvalHTTPError(t, w, ap.CodeInvalidClaim)
	}
	wantState(t, f.mustAsk(t, f.askFor(1, "web-1", "true")), ap.AskWaiting, now.Add(time.Hour))
	for range 2 { // also when the first answer was lost
		wantState(t, f.mustCancel(t, 1), ap.AskCanceled, time.Time{})
		wantState(t, f.mustCancel(t, 2), ap.AskRevoked, time.Time{})
		wantState(t, f.mustCancel(t, 3), ap.AskPickedUp, now.Add(90*time.Second))
	}
	f.requireNoSignature(t, 2, f.sendClaim(t, 2, approved))
	f.requireNoSignature(t, 3, f.sendClaim(t, 3, pickedUp))

	f.mustSend(t, f.jobFor(4, "web-1"))
	approvalHTTPError(t, f.sendCancel(t, laptopKey, "", 4, statetest.Token(statetest.ID(4))), ap.CodeInvalidClaim)
	if f.read(t, "laptop", 4).Record.Header.Decision != nil {
		t.Error("a program's request was canceled")
	}
	approvalHTTPError(t, f.sendCancel(t, laptopKey, "", 5, statetest.Token(statetest.ID(5))), ap.CodeNotFound)
}

func (f machineFixture) requireNoRoom(t *testing.T, id int) {
	t.Helper()
	code, refusal := askError(t, f.sendAsk(t, laptopKey, "", f.askFor(id, "web-1", "true")))
	if code != ap.CodeInvalidRequest || refusal != ap.RefusalRequestLimit {
		mutationEffect(t, "ask-over-the-limit", "ask %d: %q %q", id, code, refusal)
	}
}

func TestHostedAskRoom(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	freezer := listFreezer()
	freezer.validity = 24 * time.Hour
	f.e.config.Freezer = freezer
	for id := 100; id < 112; id++ { // these don't count
		f.mustSend(t, f.jobFor(id, "web-1"))
	}
	first := f.askFor(1, "web-1", "true")
	f.mustAsk(t, first)
	for id := 2; id <= 10; id++ {
		f.mustAsk(t, f.askFor(id, "web-1", "true"))
	}
	f.requireNoRoom(t, 11)
	f.mustAsk(t, first)
	askState(t, aw.KindAsk, f.sendAsk(t, laptopKey, "local-uid:2", f.askFor(11, "web-1", "true")))
	askState(t, aw.KindAsk, f.sendAsk(t, clientKey, "", f.askFor(11, "web-1", "true")))
	// A canceled one still counts for its first 10 minutes.
	f.mustCancel(t, 1)
	f.requireNoRoom(t, 12)
	f.clock.Advance(9*time.Minute + 59*time.Second)
	f.requireNoRoom(t, 12)
	f.clock.Advance(time.Second)
	f.mustAsk(t, f.askFor(12, "web-1", "true"))
	f.requireNoRoom(t, 13)

	// The open ones count however old they are, waiting or approved.
	f.clock.Advance(3 * time.Hour)
	claim := f.decide(t, "laptop", 2, ap.VoteApprove)
	f.requireNoRoom(t, 14)
	f.claim(t, 2, claim)
	f.mustAsk(t, f.askFor(14, "web-1", "true"))
	f.requireNoRoom(t, 15)
}

// The room is judged in the transaction that stores the request: another process
// can have stored one right before it.
func TestHostedAskRoomInside(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	other := f.secondProcess(t)
	for id := 1; id <= 9; id++ {
		f.mustAsk(t, f.askFor(id, "web-1", "true"))
	}
	beforeAsk(func(t *testing.T, f machineFixture) { other.mustAsk(t, f.askFor(10, "web-1", "true")) })(t, f)
	f.requireNoRoom(t, 11)
}

func TestHostedAsksAtOnce(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	processes := []machineFixture{f, f.secondProcess(t)}
	var all sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, 20)
	for i := range answers {
		p := processes[i%2]
		body := approvalHTTPBody(t, aw.HostedAskBody{ApprovalProto: 1, Ask: f.askFor(i+1, "web-1", "true")})
		all.Go(func() { answers[i] = p.do(laptopKey, "POST", askTarget, body) })
	}
	all.Wait()
	accepted := 0
	for _, w := range answers {
		switch code, refusal := askError(t, w); {
		case code == "":
			accepted++
		case refusal != ap.RefusalRequestLimit && code != ap.CodeBusy:
			t.Errorf("%q %q", code, refusal)
		}
	}
	if stored := f.countRows(t); stored > 10 || int64(accepted) != stored {
		mutationEffect(t, "ask-over-the-limit", "%d accepted, %d stored", accepted, stored)
	}
}

// What a client from before these requests uses neither shows nor takes them.
func TestHostedAskAndOlderKinds(t *testing.T) {
	t.Parallel()
	f := newAskFixture(t)
	f.mustSend(t, f.jobFor(1, "web-1"))
	for id := 2; id <= 4; id++ {
		f.mustAsk(t, f.askFor(id, "web-1", "true"))
	}
	f.mustSend(t, f.jobFor(5, "web-1"))
	var seen []string
	for cursor := ""; ; {
		query, err := (aw.HostedListQuery{Limit: 1, Cursor: cursor}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		page := approvalHTTPResponse(t, aw.KindList, f.do(laptopKey, "GET", aw.HostedRoot+"?"+query, nil))
		for _, summary := range page.Summaries {
			seen = append(seen, summary.RequestID)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if strings.Join(seen, " ") != statetest.ID(1)+" "+statetest.ID(5) {
		mutationEffect(t, "ask-in-the-older-list", "%q", seen)
	}

	draft := f.jobFor(6, "web-1")
	draft.Coordinator, draft.MintAtPickup = ap.CoordinatorAgent, true
	raw, err := json.Marshal(aw.HostedSubmitBody{ApprovalProto: 1, Draft: draft})
	if err != nil {
		t.Fatal(err)
	}
	approvalHTTPError(t, f.do(laptopKey, "POST", aw.HostedRoot, raw), ap.CodeInvalidRequest)
	if _, err := f.db.ReadV2(context.Background(), laptopRequest(6)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("stored: %v", err)
	}
	// One request ID is one request, whichever way it came.
	f.mustSend(t, f.enrollDraft(8, false, "web-3"))
	for _, id := range []int{1, 8} {
		if code, _ := askError(t, f.sendAsk(t, laptopKey, "", f.askFor(id, "web-1", "true"))); code != ap.CodeConflict {
			t.Errorf("ask with the ID %d of an older kind: %q", id, code)
		}
	}
	body := approvalHTTPBody(t, aw.HostedAskBody{ApprovalProto: 1, Ask: f.askFor(7, "web-1", "true")})
	if code, _ := askError(t, f.do(laptopKey, "POST", askTarget+"?x=1", body)); code != ap.CodeInvalidRequest {
		t.Errorf("ask with a query: %q", code)
	}
	approvalHTTPError(t, f.do(laptopKey, "GET", askTarget, nil), ap.CodeNotFound)
	approvalHTTPError(t, f.do(laptopKey, "GET", aw.HostedRoot+"/"+statetest.ID(2)+"/cancel", nil), ap.CodeNotFound)
}
