package hosted

import (
	"context"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// Step-up on both admin cancels and the cancel grace (owner decision D2,
// option A), through the real mux, sqlitestore and VerifyTOTP of
// newLockoutHarness, with a v2 engine on the same database.

const (
	stepUpBody     = `{"error":"step-up required"}` + "\n"
	cancelBusyBody = `{"error":"busy — retry"}` + "\n"
	resolvedBody   = `{"error":"request already resolved"}` + "\n"
	viewBody       = `{"error":"view changed"}` + "\n"
)

type cancelStepUpHarness struct {
	*lockoutHarness
	path   string
	e      *ApprovalV2Engine
	clock  *elapsedtest.Fake
	secret string // root's TOTP secret
	legacy int
	v2     int
}

// newCancelStepUpHarness starts a server on path with step-up on. The grace
// reads the harness clock; the v2 engine keeps its own fake clock.
func newCancelStepUpHarness(t *testing.T, path string, now time.Time) *cancelStepUpHarness {
	t.Helper()
	h := &cancelStepUpHarness{lockoutHarness: newLockoutHarness(t, path, now), path: path}
	h.srv.Human.cancelGrace.now = func() time.Time { return h.now }
	h.clock = elapsedtest.NewFake(statetest.T0)
	e, err := NewApprovalV2Engine(ApprovalV2Config{Store: h.db, Clock: h.clock, Freezer: &approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshot{}})
	if err != nil {
		t.Fatal(err)
	}
	h.e = e
	h.srv.Human.ordinaryEngine = func() *ApprovalV2Engine { return e }
	return h
}

// admin creates the admin "root" with a TOTP secret and the operator
// "operator", who votes without a factor in the race tests.
func (h *cancelStepUpHarness) admin() {
	h.t.Helper()
	ctx := context.Background()
	if err := h.db.CreateUser(ctx, &store.User{ID: "root", Username: "root", Role: "admin", CreatedAt: h.now}); err != nil {
		h.t.Fatal(err)
	}
	enrolled, err := h.srv.Human.Auth.EnrollTOTP(ctx, "root", "root")
	if err != nil {
		h.t.Fatal(err)
	}
	h.secret = enrolled.Secret
	if err := h.db.CreateUser(ctx, &store.User{ID: "operator", Username: "operator", Role: "operator", CreatedAt: h.now}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *cancelStepUpHarness) code() string  { return lockoutCode(h.t, h.secret, h.now) }
func (h *cancelStepUpHarness) wrong() string { return wrongLockoutCode(h.t, h.secret, h.now) }
func (h *cancelStepUpHarness) lastStep() string {
	return lockoutLastStep(h.t, h.db, "root")
}

// legacyRow inserts a v1 request with the given status, due at expires.
func (h *cancelStepUpHarness) legacyRow(status store.Status, expires time.Time) string {
	h.t.Helper()
	h.legacy++
	id := fmt.Sprintf("r-cancel-%d", h.legacy)
	if err := h.db.Insert(context.Background(), &store.Request{RequestID: id, ClientID: "client-1", ClientTokenSHA256: tokenSHA256("test-key"), Status: status,
		Commands: []byte(`[{"server":"web","cmd":"true","ttl_seconds":60}]`), CreatedAt: h.now, ExpiresAt: &expires, RequiredApprovals: 1}); err != nil {
		h.t.Fatal(err)
	}
	return id
}

func (h *cancelStepUpHarness) legacyState(id string) string {
	h.t.Helper()
	row, err := h.db.GetByID(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(row.Status) + "/" + row.TerminalReason
}

func (h *cancelStepUpHarness) cancelV1(session, id, code string) *httptest.ResponseRecorder {
	body := map[string]string{}
	if code != "" {
		body["step_up_totp"] = code
	}
	return h.do("POST", "/ui/request/"+id+"/cancel", session, body)
}

// submitV2 submits the next v2 record and returns its number.
func (h *cancelStepUpHarness) submitV2() int {
	h.v2++
	submitApproval(h.t, h.e, h.v2)
	return h.v2
}

func (h *cancelStepUpHarness) cancelV2(session string, n int, planHash, code string) *httptest.ResponseRecorder {
	row := readApproval(h.t, h.db, n)
	if planHash == "" {
		planHash = row.Record.Header.PlanHash
	}
	body := map[string]string{"plan_hash": planHash}
	if code != "" {
		body["step_up_totp"] = code
	}
	return h.do("POST", "/ui/v2/request/"+row.RecordHandle+"/cancel", session, body)
}

func (h *cancelStepUpHarness) v2Status(n int) string {
	if d := readApproval(h.t, h.db, n).Record.Header.Decision; d != nil {
		return string(d.Status) + "/" + d.DecidedBy
	}
	return "pending"
}

// cancelTarget is one pending request on either plane.
type cancelTarget struct {
	send     func(session, code string) *httptest.ResponseRecorder
	state    func() string
	canceled string // state after root's cancel
}

func (h *cancelStepUpHarness) target(plane string) cancelTarget {
	if plane == "v1" {
		id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
		return cancelTarget{
			send:     func(s, c string) *httptest.ResponseRecorder { return h.cancelV1(s, id, c) },
			state:    func() string { return h.legacyState(id) },
			canceled: "denied/canceled",
		}
	}
	n := h.submitV2()
	return cancelTarget{
		send:     func(s, c string) *httptest.ResponseRecorder { return h.cancelV2(s, n, "", c) },
		state:    func() string { return string(readApproval(h.t, h.db, n).RecordJSON) },
		canceled: "",
	}
}

func (h *cancelStepUpHarness) wasCanceled(plane string, target cancelTarget) bool {
	if plane == "v1" {
		return target.state() == target.canceled
	}
	return h.v2Status(h.v2) == string(ap.ApprovalCanceled)+"/root"
}

// cancelAttemptHook calls *after once, after the first real TOTP attempt:
// between a cancel's last check and its write.
type cancelAttemptHook struct {
	store.Store
	after *func()
}

func (s cancelAttemptHook) AttemptTOTP(ctx context.Context, userID string, class store.TOTPClass, secret string, step int64, now time.Time, bucket store.TOTPBucket) (store.TOTPAttempt, error) {
	got, err := s.Store.AttemptTOTP(ctx, userID, class, secret, step, now, bucket)
	if f := *s.after; f != nil {
		*s.after = nil
		f()
	}
	return got, err
}

// cancelBusyAttemptStore answers every attempt busy, before any step is spent.
type cancelBusyAttemptStore struct{ store.Store }

func (cancelBusyAttemptStore) AttemptTOTP(context.Context, string, store.TOTPClass, string, int64, time.Time, store.TOTPBucket) (store.TOTPAttempt, error) {
	return store.TOTPAttempt{}, approvalBusy(5)
}

func (h *cancelStepUpHarness) setRole(id, role string) {
	h.t.Helper()
	tx, err := h.db.BeginV2(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET role = ? WHERE id = ?`, role, id); err != nil {
		h.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		h.t.Fatal(err)
	}
}

// CANCEL-STEPUP: with step-up on, a cancel of a pending request needs a fresh
// session-class code; a missing, wrong or reused code changes nothing.
func TestCancelStepUpRequired(t *testing.T) {
	t.Parallel()
	for _, plane := range []string{"v1", "v2"} {
		t.Run(plane, func(t *testing.T) {
			h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
			h.admin()
			signIn := h.code()
			login := h.login("root", signIn)
			cookies := login.Result().Cookies()
			if login.Code != 200 || len(cookies) != 1 || cookies[0].Name != SessionCookieName {
				t.Fatalf("login = %d %s", login.Code, login.Body)
			}
			session := cookies[0].Value
			target := h.target(plane)
			before := target.state()

			w := target.send(session, "")
			if w.Code == 200 {
				t.Fatal("MUTATION-EFFECT cancel-" + plane + "-no-stepup")
			}
			if w.Code != 401 || w.Body.String() != stepUpBody || target.state() != before {
				t.Fatalf("no code = %d %s", w.Code, w.Body)
			}
			if w := target.send(session, h.wrong()); w.Code != 401 || w.Body.String() != stepUpBody || target.state() != before {
				t.Fatalf("wrong code = %d %s", w.Code, w.Body)
			}
			counted := lockoutTable(t, h.db)
			if !strings.HasPrefix(counted, "root/session/") {
				t.Fatalf("wrong code counted as %q", counted)
			}
			// The code that signed in spent its step.
			if w := target.send(session, signIn); w.Code != 401 || w.Body.String() != stepUpBody || target.state() != before {
				t.Fatalf("sign-in code reused = %d %s", w.Code, w.Body)
			}
			if got := lockoutTable(t, h.db); got != counted {
				t.Fatalf("a replayed code was counted: %q -> %q", counted, got)
			}
			h.now = h.now.Add(30 * time.Second)
			if w := target.send(session, h.code()); w.Code != 200 || !h.wasCanceled(plane, target) {
				t.Fatalf("fresh code = %d %s, state %s", w.Code, w.Body, target.state())
			}
		})
	}
}

// An empty session bucket refuses a cancel's right code with 429.
func TestCancelSessionBucketLocked(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.admin()
	session := h.session("root")
	v1, v2 := h.target("v1"), h.target("v2")
	before := [2]string{v1.state(), v2.state()}
	for i := 1; i <= 10; i++ {
		w := v1.send(session, h.wrong())
		if want := map[bool]int{true: 429, false: 401}[i == 10]; w.Code != want {
			t.Fatalf("wrong cancel code %d = %d %s", i, w.Code, w.Body)
		}
	}
	for _, target := range []cancelTarget{v1, v2} {
		w := target.send(session, h.code())
		if w.Code != 429 || w.Body.String() != lockoutBody || w.Header().Get("Retry-After") != "8640" {
			t.Fatalf("right code on an empty bucket = %d %s %q", w.Code, w.Body, w.Header().Get("Retry-After"))
		}
	}
	if [2]string{v1.state(), v2.state()} != before || h.lastStep() != "-1" {
		t.Fatal("a locked cancel changed a request or spent a step")
	}
}

// CANCEL-ORDER: a cancel that would change nothing is refused before the
// step-up, so neither a wrong nor a right code is counted or spent.
func TestCancelChecksBeforeSpendingStep(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.admin()
	aliceSecret := h.user("id-alice", "alice")
	alice, session := h.session("id-alice"), h.session("root")
	unspent := func(user string) bool {
		return lockoutTable(t, h.db) == "" && lockoutLastStep(t, h.db, user) == "-1"
	}
	// Each case sends a wrong code, then a right one.
	try := func(send func(code string) *httptest.ResponseRecorder, secret string) [2]*httptest.ResponseRecorder {
		return [2]*httptest.ResponseRecorder{send(wrongLockoutCode(t, secret, h.now)), send(lockoutCode(t, secret, h.now))}
	}
	expect := func(name string, ws [2]*httptest.ResponseRecorder, code int, body string) {
		for _, w := range ws {
			if w.Code != code || w.Body.String() != body {
				t.Fatalf("%s = %d %s, want %d %s", name, w.Code, w.Body, code, body)
			}
		}
	}

	pending := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	n := h.submitV2()
	ws := try(func(c string) *httptest.ResponseRecorder { return h.cancelV1(alice, pending, c) }, aliceSecret)
	if !unspent("id-alice") {
		t.Fatal("an operator's v1 cancel reached the step-up")
	}
	expect("operator v1", ws, 403, `{"error":"admin role required"}`+"\n")
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV2(alice, n, "", c) }, aliceSecret)
	if !unspent("id-alice") {
		t.Fatal("an operator's v2 cancel reached the step-up")
	}
	expect("operator v2", ws, 403, `{"error":"admin role required"}`+"\n")

	resolved := h.legacyRow(store.StatusDenied, h.now.Add(time.Hour))
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV1(session, resolved, c) }, h.secret)
	if !unspent("root") {
		t.Fatal("a resolved v1 row spent a code")
	}
	expect("resolved v1", ws, 409, resolvedBody)
	overdue := h.legacyRow(store.StatusPending, h.now.Add(-time.Second))
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV1(session, overdue, c) }, h.secret)
	if !unspent("root") {
		t.Fatal("an overdue v1 row spent a code")
	}
	expect("overdue v1", ws, 409, resolvedBody)
	if state := h.legacyState(overdue); state == "denied/canceled" || state == "pending/" {
		t.Fatalf("overdue row = %s", state)
	}

	decided := h.submitV2()
	approvalDeny(t, h.e, h.db, decided)
	record := string(readApproval(t, h.db, decided).RecordJSON)
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV2(session, decided, "", c) }, h.secret)
	if !unspent("root") {
		t.Fatal("MUTATION-EFFECT cancel-decided-precheck")
	}
	expect("decided v2", ws, 409, resolvedBody)
	if string(readApproval(t, h.db, decided).RecordJSON) != record {
		t.Fatal("a cancel changed a decided record")
	}

	stale := h.submitV2()
	record = string(readApproval(t, h.db, stale).RecordJSON)
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV2(session, stale, "stale-plan", c) }, h.secret)
	if !unspent("root") {
		t.Fatal("MUTATION-EFFECT cancel-plan-precheck")
	}
	expect("stale plan v2", ws, 409, viewBody)
	if string(readApproval(t, h.db, stale).RecordJSON) != record {
		t.Fatal("a stale-plan cancel changed the record")
	}

	expired := h.submitV2()
	h.clock.Advance(ap.ValidityMin + time.Second)
	ws = try(func(c string) *httptest.ResponseRecorder { return h.cancelV2(session, expired, "", c) }, h.secret)
	if !unspent("root") {
		t.Fatal("MUTATION-EFFECT cancel-clock-precheck")
	}
	expect("expired v2", ws, 409, resolvedBody)
	if status := h.v2Status(expired); !strings.HasPrefix(status, string(ap.ApprovalExpired)+"/") {
		t.Fatalf("Clock-expired record = %s", status)
	}
}

// CANCEL-RACE: a request that resolves between the checks and the cancel
// answers 409; the step is spent and nothing is canceled.
func TestCancelRowResolvesAfterStepUp(t *testing.T) {
	t.Parallel()
	for _, plane := range []string{"v1", "v2"} {
		t.Run(plane, func(t *testing.T) {
			h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
			h.admin()
			session := h.session("root")
			target := h.target(plane)
			var resolve func()
			if plane == "v1" {
				id := fmt.Sprintf("r-cancel-%d", h.legacy)
				resolve = func() {
					if _, err := h.srv.Human.Engine.SubmitVote(context.Background(), id, "operator", store.DecisionDeny, "session", ApprovalPolicy{DenyVeto: true}); err != nil {
						t.Error(err)
					}
				}
			} else {
				n := h.v2
				resolve = func() { approvalDeny(t, h.e, h.db, n) }
			}
			h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &resolve}
			w := target.send(session, h.code())
			if w.Code != 409 || w.Body.String() != resolvedBody {
				t.Fatalf("raced cancel = %d %s", w.Code, w.Body)
			}
			if resolve != nil {
				t.Fatal("the hook never ran")
			}
			if h.lastStep() == "-1" {
				t.Fatal("the raced cancel's step was not spent")
			}
			want := map[string]string{"v1": "denied/", "v2": string(ap.ApprovalDenied) + "/operator"}[plane]
			got := target.state()
			if plane == "v2" {
				got = h.v2Status(h.v2)
			}
			if got != want {
				t.Fatalf("raced request = %s, want %s", got, want)
			}
		})
	}
}

// CANCEL-BUSY: busy before any step is spent answers "busy — retry" on v2
// (v1 answers 401, as its votes do). A busy cancel after a spent step also
// answers "busy — retry": the grace that step opened covers the retry.
func TestCancelV2BusyAroundStepUp(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.admin()
	session := h.session("root")
	n := h.submitV2()
	record := string(readApproval(t, h.db, n).RecordJSON)
	unchanged := func(name string) {
		t.Helper()
		if string(readApproval(t, h.db, n).RecordJSON) != record {
			t.Fatalf("%s changed the record", name)
		}
	}

	h.e.config.Store = approvalFaultStore{ApprovalV2Store: h.db, beginErr: approvalBusy(5)}
	if w := h.cancelV2(session, n, "", h.code()); w.Code != 503 || w.Body.String() != cancelBusyBody || h.lastStep() != "-1" {
		t.Fatalf("busy Clock pass = %d %s, last_step %s", w.Code, w.Body, h.lastStep())
	}
	h.e.config.Store = h.db
	unchanged("busy Clock pass")

	h.srv.Human.Auth.store = cancelBusyAttemptStore{Store: h.db}
	w := h.cancelV2(session, n, "", h.code())
	if w.Code == 401 {
		t.Fatal("MUTATION-EFFECT cancel-busy-message")
	}
	if w.Code != 503 || w.Body.String() != cancelBusyBody || h.lastStep() != "-1" {
		t.Fatalf("busy attempt = %d %s", w.Code, w.Body)
	}
	unchanged("busy attempt")
	id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	if w := h.cancelV1(session, id, h.code()); w.Code != 401 || w.Body.String() != stepUpBody || h.legacyState(id) != "pending/" {
		t.Fatalf("v1 busy attempt = %d %s", w.Code, w.Body)
	}

	busy := func() { h.e.config.Store = approvalFaultStore{ApprovalV2Store: h.db, beginErr: approvalBusy(5)} }
	h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &busy}
	if w := h.cancelV2(session, n, "", h.code()); w.Code != 503 || w.Body.String() != cancelBusyBody {
		t.Fatalf("busy cancel after the step = %d %s", w.Code, w.Body)
	}
	if h.lastStep() == "-1" {
		t.Fatal("the step-up did not spend its step")
	}
	unchanged("busy cancel")
	h.srv.Human.Auth.store = h.db
	h.e.config.Store = h.db
	w = h.cancelV2(session, n, "", "")
	if w.Code == 401 {
		t.Fatal("MUTATION-EFFECT grace-opens-on-verify")
	}
	if w.Code != 200 || h.v2Status(n) != string(ap.ApprovalCanceled)+"/root" {
		t.Fatalf("retry in the grace = %d %s", w.Code, w.Body)
	}
}

// CANCEL-OFF: with step-up off a cancel runs as before: one engine
// transaction for a v2 cancel, no TOTP check, step_up_totp ignored.
func TestCancelStepUpOffIsUnchanged(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.srv.Human.Cfg.RequireStepUp = false
	h.admin()
	session := h.session("root")
	n := h.submitV2()
	counting := &approvalCountingStore{ApprovalV2Store: h.db}
	h.e.config.Store = counting
	w := h.cancelV2(session, n, "", h.wrong())
	if len(counting.transactions) != 1 {
		t.Fatal("MUTATION-EFFECT cancel-probe-always")
	}
	if w.Code != 200 || h.v2Status(n) != string(ap.ApprovalCanceled)+"/root" {
		t.Fatalf("v2 cancel with step-up off = %d %s", w.Code, w.Body)
	}
	id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	if w := h.cancelV1(session, id, h.wrong()); w.Code != 200 || h.legacyState(id) != "denied/canceled" {
		t.Fatalf("v1 cancel with step-up off = %d %s", w.Code, w.Body)
	}
	if lockoutRows(t, h.db) != 0 || h.lastStep() != "-1" {
		t.Fatal("a cancel with step-up off checked its code")
	}
}

// CANCEL-GRACE: a verified code covers its session's cancels for exactly five
// minutes from the code; a cancel inside the grace does not extend it.
func TestCancelGraceExpiry(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.admin()
	start := h.now
	first, second := h.session("root"), h.session("root")
	if w := h.cancelV1(first, h.legacyRow(store.StatusPending, h.now.Add(time.Hour)), h.code()); w.Code != 200 {
		t.Fatalf("first code = %d %s", w.Code, w.Body)
	}
	h.now = start.Add(30 * time.Second)
	if w := h.cancelV1(second, h.legacyRow(store.StatusPending, h.now.Add(time.Hour)), h.code()); w.Code != 200 {
		t.Fatalf("second session's code = %d %s", w.Code, w.Body)
	}
	// Inside the first grace, a cancel on either plane needs no code.
	h.now = start.Add(cancelGraceFor - time.Second)
	if w := h.cancelV1(first, h.legacyRow(store.StatusPending, h.now.Add(time.Hour)), ""); w.Code != 200 {
		t.Fatalf("v1 inside the grace = %d %s", w.Code, w.Body)
	}
	if n := h.submitV2(); h.cancelV2(first, n, "", "").Code != 200 || h.v2Status(n) != string(ap.ApprovalCanceled)+"/root" {
		t.Fatalf("v2 inside the grace = %s", h.v2Status(n))
	}
	// Exactly five minutes after its code, the second session's grace is over.
	h.now = start.Add(30*time.Second + cancelGraceFor)
	id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	if w := h.cancelV1(second, id, ""); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatal("MUTATION-EFFECT grace-no-expiry")
	}
	// The first session's grace ended too, though it cancelled within it.
	if w := h.cancelV1(first, id, ""); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatal("MUTATION-EFFECT grace-slides")
	}
	if h.legacyState(id) != "pending/" {
		t.Fatal("a cancel after the grace changed the row")
	}
	if w := h.cancelV1(first, id, h.code()); w.Code != 200 || h.legacyState(id) != "denied/canceled" {
		t.Fatalf("a fresh code after the grace = %d %s", w.Code, w.Body)
	}
}

// CANCEL-GRACE: the grace belongs to one session and covers cancels only,
// never votes or factor enrollment.
func TestCancelGraceScope(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "cancel.db"), lockoutStart())
	h.admin()
	session, other := h.session("root"), h.session("root")
	if w := h.cancelV1(session, h.legacyRow(store.StatusPending, h.now.Add(time.Hour)), h.code()); w.Code != 200 {
		t.Fatalf("cancel with a code = %d %s", w.Code, w.Body)
	}
	h.now = h.now.Add(time.Minute)
	id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	if w := h.cancelV1(other, id, ""); w.Code != 401 || w.Body.String() != stepUpBody || h.legacyState(id) != "pending/" {
		t.Fatal("MUTATION-EFFECT grace-any-session")
	}
	if n := h.submitV2(); h.cancelV2(session, n, "", "").Code != 200 {
		t.Fatal("the grace did not cover its own session")
	}
	factor := `{"error":"factor step-up required"}` + "\n"
	if w := h.enroll(session, ""); w.Code != 401 || w.Body.String() != factor {
		t.Fatal("MUTATION-EFFECT grace-covers-enroll")
	}
	if w := h.registerBegin(session, ""); w.Code != 401 || w.Body.String() != factor {
		t.Fatalf("passkey registration inside the grace = %d %s", w.Code, w.Body)
	}
	// An account whose role changes keeps its session; its grace still covers
	// no vote.
	h.setRole("root", "operator")
	if w := h.vote(session, ""); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatal("MUTATION-EFFECT grace-covers-vote")
	}
}

// CANCEL-GRACE: the grace is held in memory only, so a restart drops it.
func TestCancelGraceRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cancel.db")
	h := newCancelStepUpHarness(t, path, lockoutStart())
	h.admin()
	session := h.session("root")
	if w := h.cancelV1(session, h.legacyRow(store.StatusPending, h.now.Add(time.Hour)), h.code()); w.Code != 200 {
		t.Fatalf("cancel with a code = %d %s", w.Code, w.Body)
	}
	id := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	h.close()

	restarted := newCancelStepUpHarness(t, path, h.now.Add(time.Minute))
	restarted.secret, restarted.legacy = h.secret, h.legacy
	if w := restarted.cancelV1(session, id, ""); w.Code != 401 || w.Body.String() != stepUpBody || restarted.legacyState(id) != "pending/" {
		t.Fatalf("cancel after a restart = %d %s", w.Code, w.Body)
	}
	if w := restarted.cancelV1(session, id, restarted.code()); w.Code != 200 {
		t.Fatalf("fresh code after a restart = %d %s", w.Code, w.Body)
	}
}

// The grace is timed on time.Now's monotonic reading, and opening one drops
// every grace that has ended.
func TestCancelGraceMonotonic(t *testing.T) {
	t.Parallel()
	var g cancelGrace
	g.open("session")
	if !strings.Contains(g.until["session"].String(), " m=") {
		t.Fatal("MUTATION-EFFECT grace-wall-clock")
	}
	g.open("")
	if !g.live("session") || g.live("other") || g.live("") || len(g.until) != 1 {
		t.Fatalf("graces = %v", g.until)
	}
	start := time.Now()
	g.now = func() time.Time { return start.Add(cancelGraceFor) }
	g.open("later")
	if _, kept := g.until["session"]; kept || len(g.until) != 1 {
		t.Fatalf("an ended grace was kept: %v", g.until)
	}
}
