package hosted

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

const v1Signatures = `[{"cmd":"true","sig":"v1-signature"}]`

func (f machineFixture) poll(id string) *httptest.ResponseRecorder {
	return f.do(laptopKey, "GET", "/v1/poll/"+id, nil)
}

func (f machineFixture) approveV1(t testing.TB, id string) {
	t.Helper()
	if err := f.db.UpdateStatus(context.Background(), id, store.StatusApproved, []byte(v1Signatures), "operator"); err != nil {
		t.Fatal(err)
	}
}

func requirePollRefused(t testing.TB, what string, w *httptest.ResponseRecorder, refusal *ap.Refusal) {
	t.Helper()
	if strings.Contains(w.Body.String(), "v1-signature") {
		t.Fatalf("MUTATION-EFFECT poll-hands-out-signature\n%s: %s", what, w.Body)
	}
	var got pollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got.Status != "error" || got.Error != refusal.Error() {
		t.Errorf("%s: %d %s", what, w.Code, w.Body)
	}
}

// unreadBody fails the test if a handler reads it.
type unreadBody struct{ t *testing.T }

func (b unreadBody) Read([]byte) (int, error) {
	b.t.Error("the body was read")
	return 0, io.EOF
}

// Every place that checks the list, with a server that it doesn't allow and with
// a list that can't be read.
func TestHostedCheckPoints(t *testing.T) {
	t.Parallel()
	rowsOf := func(t *testing.T, f machineFixture) int {
		t.Helper()
		rows, err := f.db.RecentAudit(context.Background(), 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	sign := func(t *testing.T, f machineFixture) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/sign", unreadBody{t})
		r.Header.Set("Authorization", "Bearer "+laptopKey)
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, r)
		return w
	}
	for _, unusable := range []bool{false, true} {
		why := "not allowed"
		if unusable {
			why = "unusable"
		}
		// f has the rule on with web-2, and then a list as why says.
		run := func(name string, test func(t *testing.T, f machineFixture, spoil func())) {
			t.Run(name+", "+why, func(t *testing.T) {
				t.Parallel()
				f := newListFixture(t)
				f.setList(t, true, "web-1", "web-2")
				test(t, f, func() {
					if unusable {
						f.exec(t, breakList)
					} else {
						f.removeServer(t, "web-1")
					}
				})
			})
		}
		run("v2 submit", func(t *testing.T, f machineFixture, spoil func()) {
			spoil()
			want := ap.RefusalNotEnrolled
			if unusable {
				want = ap.RefusalListUnusable
			}
			if got := refusalOf(t, f.send(t, f.jobFor(1, "web-1"))); !strings.HasPrefix(got, want+": ") {
				mutationEffect(t, "submit-unlisted", "%q, want %s", got, want)
			}
		})
		run("v2 claim", func(t *testing.T, f machineFixture, spoil func()) {
			claim := f.approve(t, 1, f.jobFor(1, "web-1"))
			spoil()
			w := f.sendClaim(t, 1, claim)
			f.requireNoSignature(t, 1, w)
			if unusable {
				approvalHTTPError(t, w, ap.CodeLifecycleUnavailable)
			} else if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; got.Status != ap.ClaimMaterializationError {
				t.Errorf("claim: %+v", got)
			}
		})
		run("POST /v1/sign", func(t *testing.T, f machineFixture, spoil func()) {
			spoil()
			w := sign(t, f)
			want, status := ap.RefuseClientTooOld(), http.StatusBadRequest
			if unusable {
				want, status = ap.RefuseListUnusable(), http.StatusServiceUnavailable
			}
			if n := rowsOf(t, f); w.Code != status || !strings.Contains(w.Body.String(), want.Name) || n != 0 {
				mutationEffect(t, "v1-sign-while-on", "%d %s, and %d rows", w.Code, w.Body, n)
			}
		})
		run("v1 vote", func(t *testing.T, f machineFixture, spoil func()) {
			f.putV1(t, "v1", "laptop", laptopKey)
			spoil()
			f.s.Human.Cfg.RequireStepUp = true // the refusal comes before it
			w := f.voteV1(t, "operator", "approve", "v1")
			if row := f.v1(t, "v1"); row.Status != store.StatusPending {
				mutationEffect(t, "v1-vote-while-on", "%d %s: %s", w.Code, w.Body, row.Status)
			}
			if unusable {
				if w.Code != 503 || !strings.Contains(w.Body.String(), ap.RefusalListUnusable) {
					t.Errorf("%d %s", w.Code, w.Body)
				}
				return
			}
			requireAnswer(t, "v1 vote", w, 409, "server list changed")
		})
		run("GET /v1/poll", func(t *testing.T, f machineFixture, spoil func()) {
			f.putV1(t, "v1", "laptop", laptopKey)
			f.approveV1(t, "v1")
			spoil()
			want := ap.RefuseListChanged()
			if unusable {
				want = ap.RefuseListUnusable()
			}
			requirePollRefused(t, "approved", f.poll("v1"), want)
		})
		run("server_lookup_v2", func(t *testing.T, f machineFixture, spoil func()) {
			spoil()
			var queries []aw.ServerQuery
			for _, name := range []string{"web-1", "web-2"} {
				entry := listEntry(name)
				queries = append(queries, aw.ServerQuery{Name: entry.Name, Account: entry.Account, Host: entry.Host, Port: entry.Port, Fingerprints: entry.Fingerprints})
			}
			w := f.do(laptopKey, "POST", aw.HostedRoot+"/server-lookup", approvalHTTPBody(t, aw.HostedServerLookupBody{ApprovalProto: 1, Servers: queries}))
			if unusable {
				got, _ := aw.ClassifyHostedResponse(aw.KindServerLookup, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
				if got.Error == nil || got.Error.Message != ap.RefuseListUnusable().Error() || got.ServerLookup != nil {
					t.Errorf("%d %s", w.Code, w.Body)
				}
				return
			}
			got := approvalHTTPResponse(t, aw.KindServerLookup, w).ServerLookup
			if !got.Checks || got.TransferKeys || got.Servers[0].Listed || !got.Servers[1].Listed {
				t.Errorf("%+v", got)
			}
		})
	}
}

// The mint runs outside of any transaction, so the list can change meanwhile.
func TestHostedMintDroppedAfterRemoval(t *testing.T) {
	t.Parallel()
	for name, during := range map[string]func(*testing.T, machineFixture){
		"removed":  func(t *testing.T, f machineFixture) { f.removeServer(t, "web-1") },
		"unusable": func(t *testing.T, f machineFixture) { f.exec(t, breakList) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newListFixture(t)
			f.setList(t, true, "web-1", "web-2")
			claim := f.approve(t, 1, f.jobFor(1, "web-1"))
			before := f.read(t, "laptop", 1).RecordJSON
			signed := 0
			f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
				if signed++; signed == 1 {
					during(t, f)
				}
				return []string{approvalHTTPSignature}, nil
			})
			w := f.sendClaim(t, 1, claim)
			f.requireNoSignature(t, 1, w)
			if signed != 1 {
				t.Errorf("signed %d times", signed)
			}
			if name == "unusable" {
				approvalHTTPError(t, w, ap.CodeLifecycleUnavailable)
				if !bytes.Equal(before, f.read(t, "laptop", 1).RecordJSON) {
					t.Error("the record changed")
				}
				f.exec(t, repairList)
				if got := f.claim(t, 1, claim); len(got.Signatures) != 1 {
					t.Errorf("after the repair: %+v", got)
				}
				return
			}
			if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; got.Status != ap.ClaimMaterializationError || got.Reason != "revoked" {
				t.Errorf("claim: %+v", got)
			}
		})
	}
}

// --- /v1 ---

// The rule turns on after /v1/sign has checked it. The worker ends the row, and
// until then its page takes no vote and a poll gets nothing.
func TestV1StaleInsertIsEnded(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.s.Store = hookedInsert{f.db, func() { f.setList(t, true, "web-1") }}
	id := f.signV1(t, laptopKey)
	if row := f.v1(t, id); row.Status != store.StatusPending {
		t.Fatalf("row %+v", row)
	}
	requireAnswer(t, "vote", f.voteV1(t, "operator", "approve", id), 409, "server list changed")
	requirePollRefused(t, "pending", f.poll(id), ap.RefuseListChanged())
	f.reconcile(t)
	row := f.v1(t, id)
	if row.Status != store.StatusDenied || row.TerminalReason != "canceled" {
		mutationEffect(t, "v1-row-survives", "row %+v", row)
	}
	var evidence string
	for key, value := range outboxRows(t, f.db) {
		if strings.HasPrefix(key, "legacy-cancel:") {
			evidence += value
		}
	}
	if !strings.Contains(evidence, `"root"`) {
		t.Errorf("not in the name of who changed the list: %s", evidence)
	}
	if w := f.poll(id); !strings.Contains(w.Body.String(), `"status":"denied"`) || strings.Contains(w.Body.String(), "operator") {
		t.Errorf("poll of the ended row: %d %s", w.Code, w.Body)
	}
}

type hookedWait struct {
	store.Store
	hook func()
}

func (s hookedWait) WaitForResolution(ctx context.Context, id string, wait time.Duration) (*store.Request, error) {
	row, err := s.Store.WaitForResolution(ctx, id, wait)
	s.hook()
	return row, err
}

func TestPollWhileOn(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	for _, id := range []string{"pending", "before", "after", "between"} {
		f.putV1(t, id, "laptop", laptopKey)
	}
	f.approveV1(t, "before")
	f.approveV1(t, "between")
	if w := f.poll("before"); !strings.Contains(w.Body.String(), "v1-signature") {
		t.Fatalf("with the rule off: %s", w.Body)
	}
	// The rule turns on right after the poll has read the approved row.
	f.s.Store = hookedWait{f.db, func() { f.setList(t, true, "web-1") }}
	requirePollRefused(t, "turned on between", f.poll("between"), ap.RefuseListChanged())
	f.s.Store = f.db
	f.approveV1(t, "after") // a vote that was past its check
	for _, id := range []string{"pending", "before", "after"} {
		requirePollRefused(t, id, f.poll(id), ap.RefuseListChanged())
	}
	f.reconcile(t)
	if row := f.v1(t, "after"); row.Status != store.StatusApproved {
		t.Errorf("the approved row: %+v", row)
	}
}

// A person's denial must not reach the client as "ask again", nor a deadline.
func TestPollKeepsEndedRows(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	for _, id := range []string{"denied", "expired"} {
		f.putV1(t, id, "laptop", laptopKey)
	}
	if err := f.db.UpdateStatus(context.Background(), "denied", store.StatusDenied, nil, "operator"); err != nil {
		t.Fatal(err)
	}
	if ended, _, err := f.db.ExpireLegacy(context.Background(), "expired", f.clock.Wall().Add(2*time.Hour)); err != nil || !ended {
		t.Fatalf("expire: %v, %v", ended, err)
	}
	before := map[string]string{"denied": f.poll("denied").Body.String(), "expired": f.poll("expired").Body.String()}
	if !strings.Contains(before["denied"], `"status":"denied","approved_by_user":"operator"`) || !strings.Contains(before["expired"], `"status":"error"`) {
		t.Fatalf("with the rule off: %v", before)
	}
	f.setList(t, true, "web-1")
	for _, state := range []string{"on", "unusable"} {
		for id, want := range before {
			if w := f.poll(id); w.Code != 200 || w.Body.String() != want {
				t.Errorf("rule %s, %s row: %d %s, want %s", state, id, w.Code, w.Body, want)
			}
		}
		f.exec(t, breakList)
	}
}

func TestV1UnchangedWhileOff(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, false, "web-1") // enrolled, but nothing is checked
	id := f.signV1(t, laptopKey) // for a server that the list doesn't have
	f.reconcile(t)
	if w := f.poll(id); w.Code != 200 || w.Body.String() != `{"request_id":"`+id+`","status":"timeout"}`+"\n" {
		t.Errorf("poll of the pending row: %d %s", w.Code, w.Body)
	}
	if w := f.voteV1(t, "operator", "deny", id); w.Code != 200 {
		t.Errorf("vote: %d %s", w.Code, w.Body)
	}
	if w := f.poll(id); !strings.Contains(w.Body.String(), `"status":"denied"`) || strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("poll of the denied row: %s", w.Body)
	}
	f.putV1(t, "approved", "laptop", laptopKey)
	f.approveV1(t, "approved")
	if w := f.poll("approved"); !strings.Contains(w.Body.String(), "v1-signature") {
		t.Errorf("poll of the approved row: %s", w.Body)
	}
}

// --- Races ---

// race runs other while claim's request is between its mint and its commit:
// first lets other finish there, so that it comes before the commit. Without
// first, other starts in the claim's transaction and has to wait for it.
func (f machineFixture) race(t *testing.T, id int, claim ap.Claim, first bool, other func()) *httptest.ResponseRecorder {
	t.Helper()
	var started atomic.Bool
	done := make(chan struct{})
	start := func() {
		if started.CompareAndSwap(false, true) {
			go func() {
				defer close(done)
				other()
			}()
		}
	}
	var commit func(*sql.Tx) error
	if first {
		f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
			start()
			<-done
			return []string{approvalHTTPSignature}, nil
		})
	} else {
		commit = f.e.commit
		f.e.commit = func(tx *sql.Tx) error {
			start()
			// Long enough for other to be waiting for the lock.
			time.Sleep(50 * time.Millisecond)
			return commit(tx)
		}
	}
	w := f.sendClaim(t, id, claim)
	<-done
	if commit != nil {
		f.e.commit = commit
	}
	return w
}

func TestRaceRemovalClaim(t *testing.T) {
	t.Parallel()
	for _, removalFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("removal first %v", removalFirst), func(t *testing.T) {
			t.Parallel()
			f := newListFixture(t)
			f.setList(t, true, "web-1")
			claim := f.approve(t, 1, f.jobFor(1, "web-1"))
			_, state := readServerList(t, f.db)
			w := f.race(t, 1, claim, removalFirst, func() {
				if _, err := f.db.RemoveServer(context.Background(), "web-1", state.Revision, "root", f.clock.Wall(), nil); err != nil {
					t.Error(err)
				}
			})
			if removalFirst {
				f.requireNoSignature(t, 1, w)
				if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; got.Status != ap.ClaimMaterializationError {
					t.Errorf("claim: %+v", got)
				}
				return
			}
			if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; len(got.Signatures) != 1 {
				t.Fatalf("the claim came first: %+v", got)
			}
			again := f.sendClaim(t, 1, claim)
			f.requireNoSignature(t, 1, again)
			if got := approvalHTTPResponse(t, aw.KindClaim, again).Claim; got.Status != ap.ClaimExpired {
				t.Errorf("repeat claim: %+v", got)
			}
		})
	}
}

func TestRaceTurnOnClaim(t *testing.T) {
	t.Parallel()
	for _, turnOnFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("turning on first %v", turnOnFirst), func(t *testing.T) {
			t.Parallel()
			f := newListFixture(t)
			claim := f.approve(t, 1, f.jobFor(1, "web-1")) // no server_check
			f.mustSend(t, f.enrollDraft(2, true, "web-1"))
			w := f.race(t, 1, claim, turnOnFirst, func() {
				if answer, err := f.tap(t, "operator", 2, ap.VoteApprove); err != nil || answer.Enrollment.State != ap.EnrollApplied {
					t.Errorf("turning on: %+v, %v", answer, err)
				}
			})
			if turnOnFirst {
				f.requireNoSignature(t, 1, w)
				return
			}
			if got := approvalHTTPResponse(t, aw.KindClaim, w).Claim; len(got.Signatures) != 1 {
				t.Fatalf("the claim came first: %+v", got)
			}
			f.requireNoSignature(t, 1, f.sendClaim(t, 1, claim))
		})
	}
}

// Two people approve two enrollments at once. The second one sees what the
// first one made of the list.
func TestRaceEnrollEnroll(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		second []string
		want   string
	}{
		"the same server": {[]string{"web-1"}, ap.EnrollFailed},
		"another server":  {[]string{"web-2"}, ap.EnrollApplied},
	} {
		for _, order := range [][2]int{{1, 2}, {2, 1}} {
			t.Run(fmt.Sprintf("%s, %d first", name, order[0]), func(t *testing.T) {
				t.Parallel()
				f := newListFixture(t)
				f.setList(t, true, "web-9")
				f.mustSend(t, f.enrollDraft(1, false, "web-1"))
				f.mustSend(t, f.enrollDraft(2, false, tc.second...))
				got := map[int]string{}
				var mu sync.Mutex
				vote := func(id int) {
					answer, err := f.tap(t, "operator", id, ap.VoteApprove)
					if err != nil || answer.Enrollment == nil {
						t.Errorf("vote on %d: %+v, %v", id, answer, err)
						return
					}
					mu.Lock()
					defer mu.Unlock()
					got[id] = answer.Enrollment.State
				}
				commit := f.e.commit
				done := make(chan struct{})
				var once sync.Once
				f.e.commit = func(tx *sql.Tx) error {
					once.Do(func() {
						go func() { defer close(done); vote(order[1]) }()
						time.Sleep(50 * time.Millisecond)
					})
					return commit(tx)
				}
				vote(order[0])
				<-done
				list, state := readServerList(t, f.db)
				wantEntries, wantRevision := 3, int64(3)
				if tc.want == ap.EnrollFailed {
					wantEntries, wantRevision = 2, 2
				}
				if got[order[0]] != ap.EnrollApplied || got[order[1]] != tc.want || len(list.Entries) != wantEntries || state.Revision != wantRevision {
					mutationEffect(t, "enroll-unchecked", "outcomes %v, list %+v %+v", got, list, state)
				}
			})
		}
	}
}

func TestRaceRemovalEnroll(t *testing.T) {
	t.Parallel()
	for _, removalFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("removal first %v", removalFirst), func(t *testing.T) {
			t.Parallel()
			f := newListFixture(t)
			f.setList(t, true, "web-1")
			_, state := readServerList(t, f.db)
			draft := f.enrollDraft(1, false, "web-1")
			draft.EnrollServers.Servers[0].ReadOnly = true
			f.mustSend(t, draft)
			var removeErr error
			remove := func(check func(*sql.Tx) error) {
				_, removeErr = f.db.RemoveServer(context.Background(), "web-1", state.Revision, "root", f.clock.Wall(), check)
			}
			var answer ap.Answer
			var tapErr error
			tap := func() { answer, tapErr = f.tap(t, "operator", 1, ap.VoteApprove) }
			done := make(chan struct{})
			follow := func(other func()) {
				go func() { defer close(done); other() }()
				time.Sleep(50 * time.Millisecond)
			}
			if removalFirst {
				remove(func(*sql.Tx) error { follow(tap); return nil })
			} else {
				commit := f.e.commit
				f.e.commit = func(tx *sql.Tx) error {
					follow(func() { remove(nil) })
					return commit(tx)
				}
				tap()
			}
			<-done
			list, _ := readServerList(t, f.db)
			if tapErr != nil || answer.Enrollment == nil {
				t.Fatalf("the tap: %+v, %v", answer, tapErr)
			}
			if removalFirst {
				if removeErr != nil || answer.Enrollment.State != ap.EnrollFailed || answer.Enrollment.Reason != ap.EnrollListChanged || len(list.Entries) != 0 {
					mutationEffect(t, "enroll-unchecked", "outcome %+v, removal %v, list %+v", answer.Enrollment, removeErr, list)
				}
				return
			}
			if !errors.Is(removeErr, store.ErrListChanged) || answer.Enrollment.State != ap.EnrollApplied || len(list.Entries) != 1 || !list.Entries[0].ReadOnly {
				t.Errorf("outcome %+v, removal %v, list %+v", answer.Enrollment, removeErr, list)
			}
		})
	}
}

// Once the vote that turns the rule on has been answered, no poll hands out a
// signature any more.
func TestRacePollTurnOn(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.putV1(t, "v1", "laptop", laptopKey)
	f.approveV1(t, "v1")
	f.mustSend(t, f.enrollDraft(1, true, "web-1"))
	var on atomic.Bool
	var before, after atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for after.Load() < 20 {
				wasOn := on.Load()
				w := f.poll("v1")
				signed := strings.Contains(w.Body.String(), "v1-signature")
				if signed && wasOn {
					t.Errorf("a signature after the rule was on: %s", w.Body)
				}
				if wasOn {
					after.Add(1)
				} else if signed {
					before.Add(1)
				}
			}
		}()
	}
	for deadline := time.Now().Add(20 * time.Second); before.Load() < 8 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if answer, err := f.tap(t, "operator", 1, ap.VoteApprove); err != nil || answer.Enrollment.State != ap.EnrollApplied {
		t.Errorf("turning on: %+v, %v", answer, err)
	}
	on.Store(true)
	wg.Wait()
	if before.Load() == 0 {
		t.Error("no poll before the rule was on")
	}
}
