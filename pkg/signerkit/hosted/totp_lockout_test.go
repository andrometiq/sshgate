package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	virtualwebauthn "github.com/descope/virtualwebauthn"
	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/policystore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// The TOTP bucket at the VerifyTOTP and HTTP layers: the real mux, the real
// sqlitestore and VerifyTOTP, codes from totp.GenerateCode at the harness clock.

const (
	lockoutRPID   = "signer.example.com"
	lockoutOrigin = "https://" + lockoutRPID
	lockoutBody   = `{"error":"too many wrong codes; try again later"}` + "\n"
)

type lockoutLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockoutLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

var lockoutRequestLine = regexp.MustCompile(`^(GET|POST) /\S* -> \d{3} \(`)

// authLines returns every logged line except the server's per-request lines.
func (l *lockoutLog) authLines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(l.buf.String(), "\n"), "\n") {
		if line != "" && !lockoutRequestLine.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

type lockoutHarness struct {
	t         *testing.T
	db        *sqlitestore.DB
	srv       *Server
	now       time.Time
	log       *lockoutLog
	seq       int
	pending   map[string][2]string // session -> request id, challenge
	policy    *policyHumanHandler
	policyRow *policystore.Request
	// keepLimits leaves the per-minute limiter tables between requests.
	keepLimits bool
}

func newLockoutHarness(t *testing.T, path string, now time.Time) *lockoutHarness {
	t.Helper()
	db, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h := &lockoutHarness{t: t, db: db, now: now, log: &lockoutLog{}, pending: map[string][2]string{}}
	am, err := NewAuthManager(db, AuthConfig{RPID: lockoutRPID, RPDisplayName: "SSHGate", RPOrigins: []string{lockoutOrigin}, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	am.now = func() time.Time { return h.now }
	h.srv = NewServer("test-key", db, log.New(h.log, "", 0))
	h.srv.MachineClientID = "client-1"
	h.srv.AttachHuman(&HumanAPI{Auth: am, Engine: &ApprovalEngine{Store: db, Core: &humanVoteCore{}}, Store: db,
		Cfg: HumanAPIConfig{RequireStepUp: true}})
	t.Cleanup(h.close)
	return h
}

func (h *lockoutHarness) close() {
	h.srv.Close()
	h.db.Close()
}

// lockoutStart is a whole second near the real clock, so legacy request
// expiry and session checks stay ordinary.
func lockoutStart() time.Time { return time.Now().UTC().Truncate(time.Second) }

// user creates an operator and enrolls its TOTP secret.
func (h *lockoutHarness) user(id, name string) string {
	h.t.Helper()
	ctx := context.Background()
	if err := h.db.CreateUser(ctx, &store.User{ID: id, Username: name, Role: "operator", CreatedAt: h.now}); err != nil {
		h.t.Fatal(err)
	}
	enrolled, err := h.srv.Human.Auth.EnrollTOTP(ctx, id, name)
	if err != nil {
		h.t.Fatal(err)
	}
	return enrolled.Secret
}

func (h *lockoutHarness) session(userID string) string {
	h.t.Helper()
	session, err := h.srv.Human.Auth.IssueSession(context.Background(), userID)
	if err != nil {
		h.t.Fatal(err)
	}
	return session.ID
}

func (h *lockoutHarness) request(method, target, session string, body any) *http.Request {
	h.t.Helper()
	// The per-minute limiter is a separate control; fresh tables per request
	// keep it from answering before the bucket does.
	if !h.keepLimits || h.srv.Human.limits == nil {
		h.srv.Human.limitOnce.Do(func() {})
		h.srv.Human.initLimits()
	}
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			h.t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, target, bytes.NewReader(data))
	r.Header.Set("Origin", lockoutOrigin)
	r.Header.Set("Content-Type", "application/json")
	if session != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: session})
	}
	return r
}

func (h *lockoutHarness) do(method, target, session string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, h.request(method, target, session, body))
	return w
}

func (h *lockoutHarness) login(name, code string) *httptest.ResponseRecorder {
	return h.do("POST", "/auth/login", "", map[string]string{"username": name, "totp_code": code})
}

func (h *lockoutHarness) verify(name, code string) *httptest.ResponseRecorder {
	return h.do("POST", "/auth/totp/verify", "", map[string]string{"username": name, "code": code})
}

func (h *lockoutHarness) enroll(session, code string) *httptest.ResponseRecorder {
	return h.do("POST", "/auth/totp/enroll", session, map[string]string{"current_totp": code})
}

func (h *lockoutHarness) registerBegin(session, code string) *httptest.ResponseRecorder {
	return h.do("POST", "/auth/webauthn/register/begin", session, map[string]string{"current_totp": code})
}

// vote denies a pending legacy request with code as the step-up (none when
// empty); a request is replaced once a vote resolves it.
func (h *lockoutHarness) vote(session, code string) *httptest.ResponseRecorder {
	h.t.Helper()
	current, ok := h.pending[session]
	if !ok {
		h.seq++
		id := fmt.Sprintf("r-lockout-%d", h.seq)
		expiry := h.now.Add(time.Hour)
		if err := h.db.Insert(context.Background(), &store.Request{RequestID: id, ClientID: "client-1", Status: store.StatusPending,
			Commands: []byte(`[{"server":"web","cmd":"true","ttl_seconds":60}]`), CreatedAt: h.now, ExpiresAt: &expiry, RequiredApprovals: 1}); err != nil {
			h.t.Fatal(err)
		}
		detail := h.do("GET", "/ui/request/"+id, session, nil)
		var body struct {
			VoteChallenge struct {
				Challenge string `json:"challenge"`
			} `json:"vote_challenge"`
		}
		if err := json.Unmarshal(detail.Body.Bytes(), &body); err != nil || detail.Code != 200 || body.VoteChallenge.Challenge == "" {
			h.t.Fatalf("challenge: %d %s", detail.Code, detail.Body)
		}
		current = [2]string{id, body.VoteChallenge.Challenge}
		h.pending[session] = current
	}
	body := map[string]string{"challenge": current[1]}
	if code != "" {
		body["step_up_totp"] = code
	}
	w := h.do("POST", "/ui/request/"+current[0]+"/deny", session, body)
	if w.Code == 200 {
		delete(h.pending, session)
	}
	return w
}

func (h *lockoutHarness) policyVote(userID, code string) *httptest.ResponseRecorder {
	h.t.Helper()
	if h.policy == nil {
		handler, _, row, _ := newPolicyHumanHandlerFixture(h.t)
		row.VoteStepUpRequired = true
		handler.human = h.srv.Human
		h.policy, h.policyRow = handler, row
	}
	w := httptest.NewRecorder()
	h.policy.ServeAuthenticated(w, h.request("POST", "/ui/policy/requests/"+h.policyRow.ReviewID+"/approve", "", map[string]string{"step_up_totp": code}), userID)
	return w
}

func lockoutCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// wrongLockoutCode is six digits that match none of the three accepted steps.
func wrongLockoutCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	taken := map[string]bool{}
	for _, skew := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		taken[lockoutCode(t, secret, at.Add(skew))] = true
	}
	for i := 0; ; i++ {
		if code := fmt.Sprintf("%06d", i); !taken[code] {
			return code
		}
	}
}

func lockoutQuery(t *testing.T, db *sqlitestore.DB, query string, args ...any) string {
	t.Helper()
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var out string
	if err := tx.QueryRow(query, args...).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func lockoutRows(t *testing.T, db *sqlitestore.DB) int {
	t.Helper()
	var n int
	fmt.Sscan(lockoutQuery(t, db, `SELECT count(*) FROM totp_lockout`), &n)
	return n
}

func lockoutTable(t *testing.T, db *sqlitestore.DB) string {
	t.Helper()
	return lockoutQuery(t, db, `SELECT coalesce(group_concat(user_id||'/'||class||'/'||full_at||'/'||seen_at, ';'), '') FROM
		(SELECT * FROM totp_lockout ORDER BY user_id, class)`)
}

func lockoutLastStep(t *testing.T, db *sqlitestore.DB, userID string) string {
	t.Helper()
	return lockoutQuery(t, db, `SELECT coalesce((SELECT last_step FROM totp_replay WHERE user_id = ?), -1)`, userID)
}

// emptySignin sends ten wrong codes to the login route at one instant.
func (h *lockoutHarness) emptySignin(name, secret string) {
	h.t.Helper()
	for i := 1; i <= 10; i++ {
		w := h.login(name, wrongLockoutCode(h.t, secret, h.now))
		if want := map[bool]int{true: 429, false: 401}[i == 10]; w.Code != want {
			h.t.Fatalf("wrong login %d = %d %s, want %d", i, w.Code, w.Body, want)
		}
	}
}

func TestVerifyTOTPLockedRefusesRightCode(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	am, ctx := h.srv.Human.Auth, context.Background()
	until := h.now.Add(totpBucketRefill)
	for i := 1; i <= 10; i++ {
		err := am.VerifyTOTP(ctx, "id-alice", wrongLockoutCode(t, secret, h.now), store.TOTPClassSignIn)
		var wrong *TOTPWrongCodeError
		var locked *TOTPLockedError
		if i < 10 && (!errors.As(err, &wrong) || *wrong != (TOTPWrongCodeError{Class: store.TOTPClassSignIn, Count: i}) || !errors.Is(err, ErrAuthFailed)) {
			t.Fatalf("wrong code %d = %v", i, err)
		}
		if i == 10 && (!errors.As(err, &locked) || !lockedAs(locked, until, true) || !errors.Is(err, ErrTOTPLocked) || errors.Is(err, ErrAuthFailed)) {
			t.Fatalf("tenth wrong code = %v", err)
		}
	}
	before := lockoutLastStep(t, h.db, "id-alice")
	err := am.VerifyTOTP(ctx, "id-alice", lockoutCode(t, secret, h.now), store.TOTPClassSignIn)
	if err == nil {
		t.Fatal("MUTATION-EFFECT locked-checks-code")
	}
	var locked *TOTPLockedError
	if !errors.As(err, &locked) || !lockedAs(locked, until, false) {
		t.Fatalf("right code on an empty bucket = %v", err)
	}
	if after := lockoutLastStep(t, h.db, "id-alice"); after != before {
		t.Fatalf("refused right code moved last_step %s -> %s", before, after)
	}
}

func lockedAs(e *TOTPLockedError, until time.Time, started bool) bool {
	return e.Class == store.TOTPClassSignIn && e.Until.Equal(until) && e.Started == started
}

// uncertainAttemptStore lets the real attempt run, then reports an error, as
// an uncertain COMMIT may: whatever the attempt says, the error decides.
type uncertainAttemptStore struct{ store.Store }

func (s uncertainAttemptStore) AttemptTOTP(ctx context.Context, userID string, class store.TOTPClass, secret string, step int64, now time.Time, bucket store.TOTPBucket) (store.TOTPAttempt, error) {
	got, err := s.Store.AttemptTOTP(ctx, userID, class, secret, step, now, bucket)
	if err == nil {
		err = errors.New("attempt totp: commit: disk I/O error")
	}
	return got, err
}

func TestVerifyTOTPAttemptErrorFailsClosed(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	am, err := NewAuthManager(uncertainAttemptStore{Store: h.db}, AuthConfig{RPID: lockoutRPID, RPOrigins: []string{lockoutOrigin}, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	am.now = func() time.Time { return h.now }
	for _, class := range []store.TOTPClass{store.TOTPClassSignIn, store.TOTPClassSession} {
		h.now = h.now.Add(30 * time.Second)
		err := am.VerifyTOTP(context.Background(), "id-alice", lockoutCode(t, secret, h.now), class)
		if err == nil {
			t.Fatal("MUTATION-EFFECT attempt-error-open")
		}
		if !strings.Contains(err.Error(), "disk I/O error") || errors.Is(err, ErrTOTPLocked) {
			t.Fatalf("%s: store error = %v", class, err)
		}
	}
}

func TestStepUpEmptyCodeDoesNotLock(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	session := h.session("id-alice")
	malformed := []string{"", "abcdef", "12 345", "12345a", "１２３４５６", "1234567", "12345", " 0x123"}
	for i := 0; i < 20; i++ {
		if w := h.vote(session, malformed[i%len(malformed)]); w.Code != 401 || w.Body.String() != "{\"error\":\"step-up required\"}\n" {
			t.Fatalf("malformed step-up %q = %d %s", malformed[i%len(malformed)], w.Code, w.Body)
		}
	}
	if rows := lockoutRows(t, h.db); rows != 0 {
		t.Fatal("MUTATION-EFFECT malformed-counted")
	}
	code := lockoutCode(t, secret, h.now)
	if w := h.vote(session, code); w.Code != 200 {
		t.Fatalf("right code after malformed codes = %d %s", w.Code, w.Body)
	}
	if w := h.vote(session, code); w.Code != 401 {
		t.Fatalf("replayed code = %d %s", w.Code, w.Body)
	}
	// Thirty successes, each replayed in the other class, add no row either.
	am, ctx := h.srv.Human.Auth, context.Background()
	for i := 0; i < 30; i++ {
		h.now = h.now.Add(30 * time.Second)
		code := lockoutCode(t, secret, h.now)
		first, second := store.TOTPClassSession, store.TOTPClassSignIn
		if i%2 == 1 {
			first, second = second, first
		}
		if err := am.VerifyTOTP(ctx, "id-alice", code, first); err != nil {
			t.Fatalf("success %d: %v", i, err)
		}
		var wrong *TOTPWrongCodeError
		if err := am.VerifyTOTP(ctx, "id-alice", code, second); !errors.Is(err, ErrAuthFailed) || errors.As(err, &wrong) {
			t.Fatalf("replay %d = %v", i, err)
		}
	}
	if rows := lockoutRows(t, h.db); rows != 0 {
		t.Fatalf("successes and replays wrote %d rows", rows)
	}
}

func TestTOTPClassPerRoute(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	for i := 1; i <= 10; i++ {
		w := h.login("alice", wrongLockoutCode(t, secret, h.now))
		if i == 10 && w.Code != 429 {
			t.Fatal("MUTATION-EFFECT lock-map-login")
		}
		if i < 10 && w.Code != 401 {
			t.Fatalf("wrong login %d = %d %s", i, w.Code, w.Body)
		}
	}
	right := lockoutCode(t, secret, h.now)
	if w := h.login("alice", right); w.Code != 429 {
		t.Fatal("MUTATION-EFFECT lock-map-login")
	}
	if w := h.verify("alice", right); w.Code != 429 {
		t.Fatal("MUTATION-EFFECT verify-class-session")
	} else if w.Body.String() != lockoutBody || w.Header().Get("Retry-After") != "8640" {
		t.Fatalf("locked verify = %q Retry-After %q", w.Body, w.Header().Get("Retry-After"))
	}
	// A full session bucket: every step-up route accepts a fresh code.
	session := h.session("id-alice")
	stepUps := []struct {
		name string
		send func(session, userID, code string) *httptest.ResponseRecorder
	}{
		{"register-begin", func(s, _, c string) *httptest.ResponseRecorder { return h.registerBegin(s, c) }},
		{"vote", func(s, _, c string) *httptest.ResponseRecorder { return h.vote(s, c) }},
		{"policy-vote", func(_, u, c string) *httptest.ResponseRecorder { return h.policyVote(u, c) }},
		{"enroll", func(s, _, c string) *httptest.ResponseRecorder { return h.enroll(s, c) }},
	}
	for _, route := range stepUps {
		h.now = h.now.Add(30 * time.Second)
		w := route.send(session, "id-alice", lockoutCode(t, secret, h.now))
		if w.Code == 429 {
			t.Fatal("MUTATION-EFFECT stepup-class-signin")
		}
		if w.Code != 200 {
			t.Fatalf("%s with an empty signin bucket = %d %s", route.name, w.Code, w.Body)
		}
	}

	// Ten wrong vote step-ups empty bob's session bucket only.
	bobSecret := h.user("id-bob", "bob")
	bob := h.session("id-bob")
	for i := 1; i <= 10; i++ {
		w := h.vote(bob, wrongLockoutCode(t, bobSecret, h.now))
		if i == 10 && w.Code != 429 {
			t.Fatal("MUTATION-EFFECT lock-map-vote")
		}
		if i < 10 && (w.Code != 401 || w.Body.String() != "{\"error\":\"step-up required\"}\n") {
			t.Fatalf("wrong vote step-up %d = %d %s", i, w.Code, w.Body)
		}
	}
	right = lockoutCode(t, bobSecret, h.now)
	for _, route := range stepUps {
		w := route.send(bob, "id-bob", right)
		if w.Code != 429 {
			switch route.name {
			case "vote":
				t.Fatal("MUTATION-EFFECT lock-map-vote")
			case "policy-vote":
				t.Fatal("MUTATION-EFFECT lock-map-policy")
			}
			t.Fatalf("%s with an empty session bucket = %d %s", route.name, w.Code, w.Body)
		}
		if w.Body.String() != lockoutBody || w.Header().Get("Retry-After") != "8640" {
			t.Fatalf("%s lock = %q Retry-After %q", route.name, w.Body, w.Header().Get("Retry-After"))
		}
	}
	if w := h.login("bob", right); w.Code != 200 {
		t.Fatalf("login with an empty session bucket = %d %s", w.Code, w.Body)
	}
	h.now = h.now.Add(30 * time.Second)
	if w := h.verify("bob", lockoutCode(t, bobSecret, h.now)); w.Code != 200 {
		t.Fatalf("verify with an empty session bucket = %d %s", w.Code, w.Body)
	}
}

func TestLoginLockedAnswers429(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	start := h.now
	for i := 1; i <= 9; i++ {
		if w := h.login("alice", wrongLockoutCode(t, secret, h.now)); w.Code != 401 || w.Body.String() != "{\"error\":\"unauthorized\"}\n" {
			t.Fatalf("wrong login %d = %d %s", i, w.Code, w.Body)
		}
	}
	// The tenth wrong code empties the bucket; a right code then meets the lock.
	for _, code := range []string{wrongLockoutCode(t, secret, h.now), lockoutCode(t, secret, h.now)} {
		w := h.login("alice", code)
		if w.Code != 429 {
			t.Fatal("MUTATION-EFFECT lock-map-login")
		}
		if w.Body.String() != lockoutBody || w.Header().Get("Retry-After") != "8640" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("locked login = %q Retry-After %q cookie %q", w.Body, w.Header().Get("Retry-After"), w.Header().Get("Set-Cookie"))
		}
	}
	if w := h.login("nobody", "123456"); w.Code != 401 || lockoutRows(t, h.db) != 1 {
		t.Fatalf("unknown name = %d %s, rows %d", w.Code, w.Body, lockoutRows(t, h.db))
	}
	h.now = start.Add(totpBucketRefill - time.Second)
	if w := h.login("alice", lockoutCode(t, secret, h.now)); w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("one second early = %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	h.now = start.Add(totpBucketRefill)
	if w := h.login("alice", lockoutCode(t, secret, h.now)); w.Code != 200 || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("after the refill = %d %s", w.Code, w.Body)
	}
}

func TestTOTPWrongCodeLogged(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	const forged = "id-mallory\nauth: totp wrong code account=\"admin\""
	secret := h.user(forged, "mallory")
	long := "id-" + strings.Repeat("x", 300)
	longSecret := h.user(long, "long")
	// A success, its replay, malformed codes and refusals log nothing.
	right := lockoutCode(t, secret, h.now)
	for i, want := range []int{200, 401, 401} {
		if w := h.login("mallory", []string{right, right, "abcdef"}[i]); w.Code != want {
			t.Fatalf("uncounted login %d = %d %s", i, w.Code, w.Body)
		}
	}
	for i := 1; i <= 10; i++ {
		h.login("mallory", wrongLockoutCode(t, secret, h.now))
	}
	if w := h.login("mallory", lockoutCode(t, secret, h.now.Add(30*time.Second))); w.Code != 429 {
		t.Fatalf("refusal = %d %s", w.Code, w.Body)
	}
	if w := h.login("long", wrongLockoutCode(t, longSecret, h.now)); w.Code != 401 {
		t.Fatalf("long wrong code = %d %s", w.Code, w.Body)
	}

	stamp := h.now.UTC().Format(time.RFC3339)
	line := func(account string, count int) string {
		return fmt.Sprintf("auth: totp wrong code account=%q class=signin count=%d/10 ip=192.0.2.1 path=\"/auth/login\" server_time=%s",
			account, count, stamp)
	}
	var want []string
	for i := 1; i <= 10; i++ {
		want = append(want, line(forged, i))
	}
	want[9] += " locked_until=" + h.now.Add(totpBucketRefill).UTC().Format(time.RFC3339)
	want = append(want, line(long[:policystore.MaxIdentityBytes], 1))

	got := h.log.authLines()
	for _, l := range got {
		if !strings.HasPrefix(l, `auth: totp wrong code account="`) {
			t.Fatal("MUTATION-EFFECT log-unquoted")
		}
	}
	if len(got) != len(want) {
		t.Fatal("MUTATION-EFFECT wrong-log-missing")
	}
	for _, l := range got {
		if !strings.Contains(l, " server_time="+stamp) {
			t.Fatal("MUTATION-EFFECT log-no-server-time")
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPasskeyLoginWhileSigninLocked(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	am, ctx := h.srv.Human.Auth, context.Background()
	rp := virtualwebauthn.RelyingParty{ID: lockoutRPID, Name: "SSHGate", Origin: lockoutOrigin}
	options, challengeID, err := am.BeginRegistration(ctx, "id-alice", "sess-test")
	if err != nil {
		t.Fatal(err)
	}
	optionsJSON, _ := json.Marshal(options)
	attestation, err := virtualwebauthn.ParseAttestationOptions(string(optionsJSON))
	if err != nil {
		t.Fatal(err)
	}
	authenticator := virtualwebauthn.NewAuthenticator()
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	if _, err := am.FinishRegistration(ctx, "id-alice", "sess-test", challengeID, []byte(virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *attestation))); err != nil {
		t.Fatal(err)
	}
	authenticator.AddCredential(credential)

	h.emptySignin("alice", secret)
	before := lockoutTable(t, h.db)
	begin := func() (string, string) {
		w := h.do("POST", "/auth/webauthn/login/begin", "", map[string]string{"username": "alice"})
		var body struct {
			ChallengeID string          `json:"challenge_id"`
			Options     json.RawMessage `json:"options"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
			t.Fatalf("login begin = %d %s", w.Code, w.Body)
		}
		return body.ChallengeID, string(body.Options)
	}
	finish := func(challenge string, response json.RawMessage) *httptest.ResponseRecorder {
		return h.do("POST", "/auth/webauthn/login/finish", "", map[string]any{"username": "alice", "challenge_id": challenge, "response": response})
	}
	garbage := []string{`{}`, `"garbage"`, `[1,2]`, `{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{"clientDataJSON":"AAAA","authenticatorData":"AAAA","signature":"AAAA"}}`}
	for i := 0; i < 20; i++ {
		challenge, _ := begin()
		if w := finish(challenge, json.RawMessage(garbage[i%len(garbage)])); w.Code != 401 {
			t.Fatalf("garbage assertion %d = %d %s", i, w.Code, w.Body)
		}
	}
	challenge, assertionOptions := begin()
	parsed, err := virtualwebauthn.ParseAssertionOptions(assertionOptions)
	if err != nil {
		t.Fatal(err)
	}
	w := finish(challenge, json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, authenticator, credential, *parsed)))
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), SessionCookieName+"=") {
		t.Fatalf("passkey login with an empty signin bucket = %d %s", w.Code, w.Body)
	}
	if after := lockoutTable(t, h.db); after != before || !strings.Contains(after, "id-alice/signin/") {
		t.Fatalf("passkey attempts changed the buckets: %q -> %q", before, after)
	}
}

func TestTOTPLockSurvivesServerRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "lockout.db")
	start := lockoutStart()
	h := newLockoutHarness(t, path, start)
	secret := h.user("id-alice", "alice")
	for i := 1; i <= 10; i++ {
		w := h.login("alice", wrongLockoutCode(t, secret, h.now))
		if i == 10 && w.Code != 429 {
			t.Fatal("MUTATION-EFFECT durable-lock")
		}
	}
	h.close()

	h = newLockoutHarness(t, path, start.Add(time.Minute))
	w := h.login("alice", lockoutCode(t, secret, h.now))
	if w.Code != 429 {
		t.Fatal("MUTATION-EFFECT durable-lock")
	}
	if got := w.Header().Get("Retry-After"); got != "8580" {
		t.Fatalf("Retry-After after restart = %q", got)
	}
	h.now = start.Add(totpBucketRefill)
	if w := h.login("alice", lockoutCode(t, secret, h.now)); w.Code != 200 {
		t.Fatalf("after the refill = %d %s", w.Code, w.Body)
	}
}

// Every step is compared, even after a match, so a locked account's answer
// time does not tell a right code from a wrong one (recheck N4).
func TestMatchTOTPStepComparesEveryStep(t *testing.T) {
	t.Parallel()
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_015, 0).UTC()
	step := now.Unix() / 30
	for _, tc := range []struct {
		name string
		code string
		want int64
	}{
		{"current", lockoutCode(t, secret, now), step},
		{"previous", lockoutCode(t, secret, now.Add(-30*time.Second)), step - 1},
		{"next", lockoutCode(t, secret, now.Add(30*time.Second)), step + 1},
		{"wrong", wrongLockoutCode(t, secret, now), -1},
	} {
		compares := 0
		count := func(passcode, secret string, at time.Time, opts totp.ValidateOpts) (bool, error) {
			compares++
			return totp.ValidateCustom(passcode, secret, at, opts)
		}
		got, err := matchTOTPStep(tc.code, secret, now, count)
		if compares != 3 {
			t.Logf("%s code: %d compares", tc.name, compares)
			t.Fatal("MUTATION-EFFECT match-early-break")
		}
		if err != nil || got != tc.want {
			t.Fatalf("%s code matched %d, %v; want %d", tc.name, got, err, tc.want)
		}
	}
}

// Retry-After rounds up to the lock's end, and is never 0, even when the
// clock passes that end while the store answers.
func TestTOTPRetryAfterRoundsUp(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "lockout.db"), lockoutStart())
	secret := h.user("id-alice", "alice")
	until := h.now.Add(totpBucketRefill)
	h.emptySignin("alice", secret)

	h.now = until.Add(-1300 * time.Millisecond)
	if w := h.login("alice", lockoutCode(t, secret, h.now)); w.Code != 429 || w.Header().Get("Retry-After") != "2" {
		t.Logf("1.3 s before the end = %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
		t.Fatal("MUTATION-EFFECT retry-after-rounds-down")
	}

	h.now = until.Add(-500 * time.Millisecond)
	passed := func() { h.now = until.Add(500 * time.Millisecond) }
	h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &passed}
	w := h.login("alice", lockoutCode(t, secret, h.now))
	if passed != nil {
		t.Fatal("the hook never ran")
	}
	if w.Code != 429 || w.Body.String() != lockoutBody {
		t.Fatalf("locked at the store, past the end at the answer = %d %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Logf("Retry-After %q", got)
		t.Fatal("MUTATION-EFFECT retry-after-zero")
	}
}
