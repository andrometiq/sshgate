package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

type passkeySignCore struct{ humanVoteCore }

func (c *passkeySignCore) SignApproved(cmds []signerkit.HostedSignCommand, _ time.Time) ([]signerkit.HostedSignResult, error) {
	return make([]signerkit.HostedSignResult, len(cmds)), nil
}

func testWA(t *testing.T, h *cancelStepUpHarness, userID, sessionID string) (virtualwebauthn.RelyingParty, virtualwebauthn.Authenticator, virtualwebauthn.Credential, int64) {
	t.Helper()
	rp := virtualwebauthn.RelyingParty{ID: lockoutRPID, Name: "SSHGate", Origin: lockoutOrigin}
	options, chalID, err := h.srv.Human.Auth.BeginRegistration(context.Background(), userID, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(options)
	att, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	row, err := h.srv.Human.Auth.FinishRegistration(context.Background(), userID, sessionID, chalID, []byte(virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *att)))
	if err != nil {
		t.Fatal(err)
	}
	auth.AddCredential(cred)
	return rp, auth, cred, row.ID
}

func makeStepUpPayload(t *testing.T, h *cancelStepUpHarness, sessionID string, rp virtualwebauthn.RelyingParty, auth virtualwebauthn.Authenticator, cred virtualwebauthn.Credential) map[string]any {
	t.Helper()
	w := h.do("POST", "/auth/webauthn/stepup/begin", sessionID, map[string]string{})
	if w.Code != http.StatusOK {
		t.Fatalf("stepup/begin = %d %s", w.Code, w.Body)
	}
	var resp struct {
		ChallengeID string          `json:"challenge_id"`
		Options     json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	parsed, err := virtualwebauthn.ParseAssertionOptions(string(resp.Options))
	if err != nil {
		t.Fatal(err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsed)
	return map[string]any{
		"challenge_id": resp.ChallengeID,
		"response":     json.RawMessage(assertion),
	}
}

func TestWebAuthnUVRequiredRejectedOnRegisterLoginAndStepUp(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "uv.db"), lockoutStart())
	h.user("id-alice", "alice")
	sess := h.session("id-alice")
	am, ctx := h.srv.Human.Auth, context.Background()
	rp := virtualwebauthn.RelyingParty{ID: lockoutRPID, Name: "SSHGate", Origin: lockoutOrigin}

	// UP-only registration (UserNotVerified: true) must be rejected with ErrAuthFailed.
	regOpts, regChal, err := am.BeginRegistration(ctx, "id-alice", sess)
	if err != nil {
		t.Fatal(err)
	}
	rawReg, _ := json.Marshal(regOpts)
	att, err := virtualwebauthn.ParseAttestationOptions(string(rawReg))
	if err != nil {
		t.Fatal(err)
	}
	upOnlyAuth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	if _, err := am.FinishRegistration(ctx, "id-alice", sess, regChal, []byte(virtualwebauthn.CreateAttestationResponse(rp, upOnlyAuth, cred, *att))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("UP-only FinishRegistration = %v, want ErrAuthFailed", err)
	}

	// Register with UV=true, then try UP-only assertion on both login and step-up.
	rp, auth, goodCred, _ := testWA(t, h, "id-alice", sess)
	upOnly := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true})
	upOnly.AddCredential(goodCred)

	loginOpts, loginChal, err := am.BeginLogin(ctx, "id-alice")
	if err != nil {
		t.Fatal(err)
	}
	rawLogin, _ := json.Marshal(loginOpts)
	parsedLogin, err := virtualwebauthn.ParseAssertionOptions(string(rawLogin))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := am.FinishLogin(ctx, "id-alice", loginChal, []byte(virtualwebauthn.CreateAssertionResponse(rp, upOnly, goodCred, *parsedLogin))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("UP-only FinishLogin = %v, want ErrAuthFailed", err)
	}

	stepOpts, stepChal, err := am.BeginStepUp(ctx, "id-alice", sess)
	if err != nil {
		t.Fatal(err)
	}
	rawStep, _ := json.Marshal(stepOpts)
	parsedStep, err := virtualwebauthn.ParseAssertionOptions(string(rawStep))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := am.FinishStepUp(ctx, "id-alice", sess, stepChal, []byte(virtualwebauthn.CreateAssertionResponse(rp, upOnly, goodCred, *parsedStep))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("UP-only FinishStepUp = %v, want ErrAuthFailed", err)
	}

	// Confirm UV=true succeeds on step-up.
	stepOpts2, stepChal2, err := am.BeginStepUp(ctx, "id-alice", sess)
	if err != nil {
		t.Fatal(err)
	}
	rawStep2, _ := json.Marshal(stepOpts2)
	parsedStep2, _ := virtualwebauthn.ParseAssertionOptions(string(rawStep2))
	if _, err := am.FinishStepUp(ctx, "id-alice", sess, stepChal2, []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, goodCred, *parsedStep2))); err != nil {
		t.Fatalf("UV=true FinishStepUp = %v", err)
	}
}

func TestWebAuthnCeremonySessionReplayCloneWarningAndSubCap(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "ceremony.db"), lockoutStart())
	h.user("id-alice", "alice")
	sessA, sessB := h.session("id-alice"), h.session("id-alice")
	am, ctx := h.srv.Human.Auth, context.Background()
	rp, auth, cred, _ := testWA(t, h, "id-alice", sessA)

	// Cross-ceremony: login challenge rejected by FinishStepUp.
	loginOpts, loginChal, err := am.BeginLogin(ctx, "id-alice")
	if err != nil {
		t.Fatal(err)
	}
	rawLogin, _ := json.Marshal(loginOpts)
	parsedLogin, _ := virtualwebauthn.ParseAssertionOptions(string(rawLogin))
	loginResp := []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedLogin))
	if _, err := am.FinishStepUp(ctx, "id-alice", sessA, loginChal, loginResp); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("login challenge in FinishStepUp = %v, want ErrAuthFailed", err)
	}

	// Cross-ceremony: step-up challenge rejected by FinishLogin.
	stepOpts, stepChal, err := am.BeginStepUp(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawStep, _ := json.Marshal(stepOpts)
	parsedStep, _ := virtualwebauthn.ParseAssertionOptions(string(rawStep))
	stepResp := []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedStep))
	if _, err := am.FinishLogin(ctx, "id-alice", stepChal, stepResp); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("stepup challenge in FinishLogin = %v, want ErrAuthFailed", err)
	}

	// Cross-session: step-up challenge minted under sessA rejected under sessB.
	stepOpts2, stepChal2, err := am.BeginStepUp(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawStep2, _ := json.Marshal(stepOpts2)
	parsedStep2, _ := virtualwebauthn.ParseAssertionOptions(string(rawStep2))
	stepResp2 := []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedStep2))
	if _, err := am.FinishStepUp(ctx, "id-alice", sessB, stepChal2, stepResp2); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cross-session FinishStepUp = %v, want ErrAuthFailed", err)
	}

	// Cross-session: registration challenge minted under sessA rejected under sessB.
	regOpts, regChal, err := am.BeginRegistration(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawReg, _ := json.Marshal(regOpts)
	att, _ := virtualwebauthn.ParseAttestationOptions(string(rawReg))
	c2 := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	if _, err := am.FinishRegistration(ctx, "id-alice", sessB, regChal, []byte(virtualwebauthn.CreateAttestationResponse(rp, auth, c2, *att))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cross-session FinishRegistration = %v, want ErrAuthFailed", err)
	}

	// Step-up TTL (2 minutes) expiry.
	expOpts, expChal, err := am.BeginStepUp(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawExp, _ := json.Marshal(expOpts)
	parsedExp, _ := virtualwebauthn.ParseAssertionOptions(string(rawExp))
	expResp := []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedExp))
	h.now = h.now.Add(2*time.Minute + time.Second)
	if _, err := am.FinishStepUp(ctx, "id-alice", sessA, expChal, expResp); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expired FinishStepUp = %v, want ErrAuthFailed", err)
	}

	// Separate step-up challenge sub-cap: filling 8 step-up challenges must NOT
	// starve BeginLogin or BeginRegistration!
	for i := 0; i < maxActiveChallengesPerUser; i++ {
		if _, _, err := am.BeginStepUp(ctx, "id-alice", sessA); err != nil {
			t.Fatalf("BeginStepUp(%d): %v", i+1, err)
		}
	}
	if _, _, err := am.BeginStepUp(ctx, "id-alice", sessA); !errors.Is(err, ErrAuthRateLimited) {
		t.Fatalf("9th BeginStepUp = %v, want ErrAuthRateLimited", err)
	}
	if _, _, err := am.BeginLogin(ctx, "id-alice"); err != nil {
		t.Fatalf("BeginLogin starved by stepup sub-cap: %v", err)
	}
	if _, _, err := am.BeginRegistration(ctx, "id-alice", sessA); err != nil {
		t.Fatalf("BeginRegistration starved by stepup sub-cap: %v", err)
	}
	// Advance past TTL to clear those pending challenges.
	h.now = h.now.Add(6 * time.Minute)

	// CloneWarning rejection on BOTH FinishStepUp and FinishLogin:
	// Set non-zero SignCount = 5 and complete one step-up to persist counter 5.
	cred.Counter = 5
	auth = virtualwebauthn.NewAuthenticator()
	auth.AddCredential(cred)
	okOpts, okChal, err := am.BeginStepUp(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawOK, _ := json.Marshal(okOpts)
	parsedOK, _ := virtualwebauthn.ParseAssertionOptions(string(rawOK))
	if _, err := am.FinishStepUp(ctx, "id-alice", sessA, okChal, []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedOK))); err != nil {
		t.Fatalf("counter=5 FinishStepUp: %v", err)
	}

	// Now present a cloned authenticator whose counter stayed at 5 (did not advance!).
	cloneOpts, cloneChal, err := am.BeginStepUp(ctx, "id-alice", sessA)
	if err != nil {
		t.Fatal(err)
	}
	rawClone, _ := json.Marshal(cloneOpts)
	parsedClone, _ := virtualwebauthn.ParseAssertionOptions(string(rawClone))
	if _, err := am.FinishStepUp(ctx, "id-alice", sessA, cloneChal, []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedClone))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cloned FinishStepUp = %v, want ErrAuthFailed", err)
	}

	cloneLoginOpts, cloneLoginChal, err := am.BeginLogin(ctx, "id-alice")
	if err != nil {
		t.Fatal(err)
	}
	rawCloneLogin, _ := json.Marshal(cloneLoginOpts)
	parsedCloneLogin, _ := virtualwebauthn.ParseAssertionOptions(string(rawCloneLogin))
	if _, err := am.FinishLogin(ctx, "id-alice", cloneLoginChal, []byte(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsedCloneLogin))); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cloned FinishLogin = %v, want ErrAuthFailed", err)
	}

	// Concurrent assertions with advancing counters preserve monotonic SignCount.
	var wg sync.WaitGroup
	var maxMu sync.Mutex
	var maxSucceeded uint32
	for i := uint32(10); i < 14; i++ {
		cCopy := cred
		cCopy.Counter = i
		aCopy := virtualwebauthn.NewAuthenticator()
		aCopy.AddCredential(cCopy)
		o, cid, err := am.BeginStepUp(ctx, "id-alice", sessA)
		if err != nil {
			t.Fatal(err)
		}
		ro, _ := json.Marshal(o)
		po, _ := virtualwebauthn.ParseAssertionOptions(string(ro))
		resp := []byte(virtualwebauthn.CreateAssertionResponse(rp, aCopy, cCopy, *po))
		wg.Add(1)
		go func(counter uint32, id string, body []byte) {
			defer wg.Done()
			if _, err := am.FinishStepUp(ctx, "id-alice", sessA, id, body); err == nil {
				maxMu.Lock()
				if counter > maxSucceeded {
					maxSucceeded = counter
				}
				maxMu.Unlock()
			}
		}(i, cid, resp)
	}
	wg.Wait()
	if maxSucceeded < 10 {
		t.Fatalf("expected at least one concurrent FinishStepUp with counter >= 10 to succeed, maxSucceeded=%d", maxSucceeded)
	}
	rows, err := h.db.ListCredentials(ctx, "id-alice")
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListCredentials after concurrent assertions = (%d rows, %v)", len(rows), err)
	}
	var stored webauthn.Credential
	if err := json.Unmarshal(rows[0].Blob, &stored); err != nil {
		t.Fatalf("unmarshal stored credential: %v", err)
	}
	if stored.Authenticator.SignCount != maxSucceeded {
		t.Fatalf("stored SignCount = %d, want maxSucceeded=%d (monotonic persistence)", stored.Authenticator.SignCount, maxSucceeded)
	}
}

func TestPasskeyStepUpVotesCancelDenyAllAndRL3LockoutBypass(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "stepup-e2e.db"), lockoutStart())
	h.srv.Human.Engine.Core = &passkeySignCore{}
	h.admin()
	opSecret := h.user("id-op", "op")
	opSess := h.session("id-op")
	adminSess := h.session("root")

	// Before registering passkeys: stepup/begin returns 400 and viewer_has_passkey is false.
	if w := h.do("POST", "/auth/webauthn/stepup/begin", opSess, map[string]string{}); w.Code != 400 || !bytes.Contains(w.Body.Bytes(), []byte("no passkeys registered")) {
		t.Fatalf("stepup/begin without passkeys = %d %s", w.Code, w.Body)
	}
	if w := h.do("GET", "/ui/pending", opSess, nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"viewer_has_passkey":false`)) {
		t.Fatalf("pending viewer_has_passkey false: %d %s", w.Code, w.Body)
	}

	// Enroll passkeys via real HTTP register/begin (TOTP) -> register/finish.
	rp := virtualwebauthn.RelyingParty{ID: lockoutRPID, Name: "SSHGate", Origin: lockoutOrigin}
	enrollPasskeyHTTP := func(sess string, body map[string]any) (virtualwebauthn.Authenticator, virtualwebauthn.Credential) {
		w := h.do("POST", "/auth/webauthn/register/begin", sess, body)
		if w.Code != 200 {
			t.Fatalf("register/begin = %d %s", w.Code, w.Body)
		}
		var beg struct {
			ChallengeID string          `json:"challenge_id"`
			Options     json.RawMessage `json:"options"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &beg); err != nil {
			t.Fatal(err)
		}
		att, err := virtualwebauthn.ParseAttestationOptions(string(beg.Options))
		if err != nil {
			t.Fatal(err)
		}
		a := virtualwebauthn.NewAuthenticator()
		c := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
		wf := h.do("POST", "/auth/webauthn/register/finish", sess, map[string]any{
			"challenge_id": beg.ChallengeID,
			"response":     json.RawMessage(virtualwebauthn.CreateAttestationResponse(rp, a, c, *att)),
		})
		if wf.Code != 200 {
			t.Fatalf("register/finish = %d %s", wf.Code, wf.Body)
		}
		a.AddCredential(c)
		return a, c
	}

	opAuth, opCred := enrollPasskeyHTTP(opSess, map[string]any{"current_totp": lockoutCode(t, opSecret, h.now)})
	adminAuth, adminCred := enrollPasskeyHTTP(adminSess, map[string]any{"current_totp": h.code()})

	// Enroll a SECOND passkey for operator using passkey step-up instead of TOTP!
	_, _ = enrollPasskeyHTTP(opSess, map[string]any{"step_up_webauthn": makeStepUpPayload(t, h, opSess, rp, opAuth, opCred)})

	// Seed a v1 and a v2 request; verify viewer_has_passkey is true on pending, v1 detail, and v2 detail.
	v1ID := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	n1 := h.submitV2()
	if _, _, err := h.e.mutate(context.Background(), approvalKey(n1), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	v2Row1 := readApproval(t, h.db, n1)

	getChallenge := func(path string) string {
		w := h.do("GET", path, opSess, nil)
		if w.Code != 200 {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		var b struct {
			ViewerHasPasskey bool `json:"viewer_has_passkey"`
			VoteChallenge    struct {
				Challenge string `json:"challenge"`
			} `json:"vote_challenge"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || !b.ViewerHasPasskey || b.VoteChallenge.Challenge == "" {
			t.Fatalf("GET %s body = %+v (%s)", path, b, w.Body)
		}
		return b.VoteChallenge.Challenge
	}
	v1Chal := getChallenge("/ui/request/" + v1ID)
	v2Chal1 := getChallenge("/ui/v2/request/" + v2Row1.RecordHandle)

	// Mutual exclusivity: supplying both step_up_totp and step_up_webauthn -> 400 (spends neither!).
	sparePayload := makeStepUpPayload(t, h, opSess, rp, opAuth, opCred)
	if w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        v2Chal1,
		"step_up_totp":     "123456",
		"step_up_webauthn": sparePayload,
	}); w.Code != 400 || !bytes.Contains(w.Body.Bytes(), []byte("supply only one step-up method")) {
		t.Fatalf("mutual exclusivity = %d %s", w.Code, w.Body)
	}

	// Pre-check ordering: stale challenge returns 409 BEFORE consuming sparePayload!
	if w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        "stale-challenge",
		"step_up_webauthn": sparePayload,
	}); w.Code != 409 {
		t.Fatalf("stale challenge = %d %s", w.Code, w.Body)
	}

	// Failed passkey step-up returns 401 "step-up required", NEVER "unauthorized".
	if w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        v2Chal1,
		"step_up_webauthn": map[string]any{"challenge_id": "bogus", "response": json.RawMessage(`{}`)},
	}); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatalf("failed passkey step-up = %d %s, want 401 step-up required", w.Code, w.Body)
	}

	// Approve v1 with the unspent sparePayload -> 200 and vote recorded with authn_method="webauthn"!
	if w := h.do("POST", "/ui/request/"+v1ID+"/approve", opSess, map[string]any{
		"challenge":        v1Chal,
		"step_up_webauthn": sparePayload,
	}); w.Code != 200 {
		t.Fatalf("v1 passkey approve = %d %s", w.Code, w.Body)
	}
	v1Votes, err := h.db.ListVotes(context.Background(), v1ID)
	if err != nil || len(v1Votes) != 1 || v1Votes[0].AuthnMethod != "webauthn" {
		t.Fatalf("v1 votes = %+v, err=%v; want authn_method=webauthn", v1Votes, err)
	}

	// R-L3: lock operator's session TOTP bucket (10 wrong codes -> 429 on valid TOTP),
	// then prove passkey step-up STILL approves v2 (authn="webauthn") AND rotates TOTP!
	for i := 1; i <= 10; i++ {
		w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
			"challenge":    v2Chal1,
			"step_up_totp": wrongLockoutCode(t, opSecret, h.now),
		})
		if want := map[bool]int{true: 429, false: 401}[i == 10]; w.Code != want {
			t.Fatalf("lockout wrong code %d = %d %s", i, w.Code, w.Body)
		}
	}
	lockoutBefore := lockoutTable(t, h.db)
	// Advance signed-in rate-limit window (1m) so we don't hit the 12/min vote rate limit.
	h.srv.Human.signedInLimiter().now = func() time.Time { return h.now.Add(2 * time.Minute) }

	// Valid TOTP is refused 429 while locked.
	h.now = h.now.Add(30 * time.Second)
	if w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":    v2Chal1,
		"step_up_totp": lockoutCode(t, opSecret, h.now),
	}); w.Code != 429 {
		t.Fatalf("locked TOTP = %d %s, want 429", w.Code, w.Body)
	}
	// Passkey step-up succeeds despite TOTP session lockout!
	if w := h.do("POST", "/ui/v2/request/"+v2Row1.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        v2Chal1,
		"step_up_webauthn": makeStepUpPayload(t, h, opSess, rp, opAuth, opCred),
	}); w.Code != 200 {
		t.Fatalf("R-L3 v2 passkey approve while TOTP locked = %d %s", w.Code, w.Body)
	}
	afterV2 := readApproval(t, h.db, n1)
	if len(afterV2.Record.Header.Votes) != 1 || afterV2.Record.Header.Votes[0].Authn != "webauthn" {
		t.Fatalf("v2 votes = %+v, want authn=webauthn", afterV2.Record.Header.Votes)
	}
	if lockoutTable(t, h.db) != lockoutBefore {
		t.Fatal("passkey step-up mutated totp_lockout")
	}
	// Operator can also rotate TOTP via passkey step-up while TOTP is locked.
	if w := h.do("POST", "/auth/totp/enroll", opSess, map[string]any{
		"step_up_webauthn": makeStepUpPayload(t, h, opSess, rp, opAuth, opCred),
	}); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"secret"`)) {
		t.Fatalf("R-L3 totp/enroll via passkey = %d %s", w.Code, w.Body)
	}

	// Busy on v2 vote after passkey step-up returns "busy — retry with a fresh passkey check".
	nBusy := h.submitV2()
	if _, _, err := h.e.mutate(context.Background(), approvalKey(nBusy), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	v2Busy := readApproval(t, h.db, nBusy)
	busyChal := getChallenge("/ui/v2/request/" + v2Busy.RecordHandle)
	origV2Store := h.e.config.Store
	var busyCalls int
	h.e.config.Store = &denyAllFaultStore{
		ApprovalV2Store: origV2Store,
		onBegin: func(call int32) error {
			busyCalls++
			// Calls 1 & 2 are pre-checks; call 3 is the post-step-up vote commit.
			if call == 3 {
				return approvalBusy(5)
			}
			return nil
		},
	}
	wBusy := h.do("POST", "/ui/v2/request/"+v2Busy.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        busyChal,
		"step_up_webauthn": makeStepUpPayload(t, h, opSess, rp, opAuth, opCred),
	})
	h.e.config.Store = origV2Store
	if wBusy.Code != 503 || wBusy.Body.String() != `{"error":"busy — retry with a fresh passkey check"}`+"\n" {
		t.Fatalf("v2 busy after passkey step-up = %d %s", wBusy.Code, wBusy.Body)
	}

	// Admin cancel with passkey opens cancelGrace, and deny-all still requires fresh passkey step-up.
	nCancel1 := h.submitV2()
	nCancel2 := h.submitV2()
	rowC1 := readApproval(t, h.db, nCancel1)
	if w := h.do("POST", "/ui/v2/request/"+rowC1.RecordHandle+"/cancel", adminSess, map[string]any{
		"plan_hash":        rowC1.Record.Header.PlanHash,
		"step_up_webauthn": makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred),
	}); w.Code != 200 {
		t.Fatalf("admin passkey cancel = %d %s", w.Code, w.Body)
	}
	// cancelGrace is now open: second single cancel succeeds without step-up.
	if w := h.cancelV2(adminSess, nCancel2, "", ""); w.Code != 200 {
		t.Fatalf("second cancel under passkey-opened grace = %d %s", w.Code, w.Body)
	}
	// Bulk deny-all ignores cancelGrace and accepts fresh passkey step-up.
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))
	if w := h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, ""); w.Code != 401 {
		t.Fatalf("deny-all under grace = %d %s, want 401", w.Code, w.Body)
	}
	wDA := h.do("POST", "/ui/v2/deny-all/confirm", adminSess, map[string]any{
		"snapshot_id":      snap.SnapshotID,
		"challenge":        snap.Challenge,
		"step_up_webauthn": makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred),
	})
	resDA := decodeDenyAllConfirm(t, wDA)
	if resDA.Canceled != 1 {
		t.Fatalf("deny-all passkey confirm = %+v", resDA)
	}
}

func TestPasskeyPolicyVoteRejected400BeforeStepUp(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "policy-passkey.db"), lockoutStart())
	h.user("id-op", "op")
	opSess := h.session("id-op")
	rp, opAuth, opCred, _ := testWA(t, h, "id-op", opSess)
	payload := makeStepUpPayload(t, h, opSess, rp, opAuth, opCred)

	for _, stepUpRequired := range []bool{false, true} {
		for _, decision := range []string{"approve", "deny"} {
			handler, policy, row, _ := newPolicyHumanHandlerFixture(t)
			row.VoteStepUpRequired = stepUpRequired
			handler.human = h.srv.Human
			beforeVotes := len(policy.votes[row.Key()])
			w := httptest.NewRecorder()
			req := h.request("POST", "/ui/policy/requests/"+row.ReviewID+"/"+decision, "", map[string]any{
				"step_up_webauthn": payload,
			})
			handler.ServeAuthenticated(w, req, "id-op")
			if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte("policy votes require TOTP step-up")) {
				t.Fatalf("policy %s (stepUp=%v) = %d %s", decision, stepUpRequired, w.Code, w.Body)
			}
			if len(policy.votes[row.Key()]) != beforeVotes {
				t.Fatalf("policy vote mutated state: %d -> %d", beforeVotes, len(policy.votes[row.Key()]))
			}
		}
	}
	// Prove the passkey step-up challenge was NEVER consumed by the rejected policy vote!
	if err := h.srv.Human.verifyWebAuthnStepUp(context.WithValue(context.Background(), voteSessionContextKey{}, voteSession{ID: opSess}), "id-op", &webAuthnStepUpPayload{
		ChallengeID: payload["challenge_id"].(string),
		Response:    payload["response"].(json.RawMessage),
	}); err != nil {
		t.Fatalf("rejected policy vote consumed passkey challenge: %v", err)
	}
}

func TestPasskeyCredentialsListAndDeleteEndpoints(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "creds.db"), lockoutStart())
	h.admin()
	h.srv.Human.Cfg.RequireStepUp = false // Credential delete MUST STILL demand factor step-up!
	if err := h.db.CreateUser(context.Background(), &store.User{ID: "u-pkonly", Username: "pkonly", Role: "operator", CreatedAt: h.now}); err != nil {
		t.Fatal(err)
	}
	pkSess := h.session("u-pkonly")
	adminSess := h.session("root")

	rp, pkAuth1, pkCred1, pkID1 := testWA(t, h, "u-pkonly", pkSess)
	_, _, _, adminCredID := testWA(t, h, "root", adminSess)

	// GET /auth/webauthn/credentials lists metadata only (no raw blob/public key).
	wList := h.do("GET", "/auth/webauthn/credentials", pkSess, nil)
	if wList.Code != 200 {
		t.Fatalf("list creds = %d %s", wList.Code, wList.Body)
	}
	if strings.Contains(wList.Body.String(), "PublicKey") || strings.Contains(wList.Body.String(), "blob") {
		t.Fatalf("list creds leaked raw credential fields: %s", wList.Body)
	}
	var listed struct {
		Username    string             `json:"username"`
		Role        string             `json:"role"`
		HasTOTP     bool               `json:"has_totp"`
		Credentials []uiCredentialItem `json:"credentials"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Username != "pkonly" || listed.Role != "operator" || listed.HasTOTP || len(listed.Credentials) != 1 || listed.Credentials[0].ID != pkID1 || len(listed.Credentials[0].CredentialIDPrefix) != 8 {
		t.Fatalf("unexpected credentials response: %+v", listed)
	}

	// Invalid IDs -> 400.
	for _, bad := range []string{"0", "-5", "abc"} {
		if w := h.do("POST", "/auth/webauthn/credentials/"+bad+"/delete", pkSess, map[string]string{}); w.Code != 400 {
			t.Fatalf("delete %q = %d %s, want 400", bad, w.Code, w.Body)
		}
	}

	// Cross-user credential ID -> 404 BEFORE spending step-up!
	spare := makeStepUpPayload(t, h, pkSess, rp, pkAuth1, pkCred1)
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", adminCredID), pkSess, map[string]any{"step_up_webauthn": spare}); w.Code != 404 {
		t.Fatalf("delete other user cred = %d %s, want 404", w.Code, w.Body)
	}

	// Last factor (no TOTP, 1 passkey) -> 409 BEFORE spending step-up!
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", pkID1), pkSess, map[string]any{"step_up_webauthn": spare}); w.Code != 409 || !bytes.Contains(w.Body.Bytes(), []byte("cannot remove last authentication factor")) {
		t.Fatalf("delete last factor = %d %s, want 409", w.Code, w.Body)
	}

	// Add a 2nd passkey for pkonly; now deleting without step-up must STILL 401 (even with RequireStepUp=false)!
	_, _, _, pkID2 := testWA(t, h, "u-pkonly", pkSess)
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", pkID2), pkSess, map[string]string{}); w.Code != 401 || w.Body.String() != `{"error":"factor step-up required"}`+"\n" {
		t.Fatalf("delete without step-up = %d %s, want 401 factor step-up required", w.Code, w.Body)
	}

	// Verify spare challenge survived the 404 and 409 pre-checks and deletes pkID2!
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", pkID2), pkSess, map[string]any{"step_up_webauthn": spare}); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"deleted":true`)) {
		t.Fatalf("delete pkID2 with unspent passkey challenge = %d %s", w.Code, w.Body)
	}

	// cancelGrace MUST NOT cover credential deletion on admin!
	h.srv.Human.cancelGrace.open(adminSess)
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", adminCredID), adminSess, map[string]string{}); w.Code != 401 {
		t.Fatalf("admin delete under cancelGrace = %d %s, want 401", w.Code, w.Body)
	}
	// Admin deletes their sole passkey via TOTP (admin has TOTP enrolled -> allowed!).
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", adminCredID), adminSess, map[string]string{"step_up_totp": h.code()}); w.Code != 200 {
		t.Fatalf("admin delete with TOTP = %d %s", w.Code, w.Body)
	}
}

type busyUpdateCredentialStore struct{ store.Store }

func (busyUpdateCredentialStore) UpdateCredential(context.Context, int64, []byte) error {
	return approvalBusy(5)
}

func TestPasskeyStepUpBusyRequiresFreshCheckAndDedicatedBeginBucket(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "passkey-busy.db"), lockoutStart())
	h.srv.Human.Engine.Core = &passkeySignCore{}
	h.admin()
	opSecret := h.user("id-op", "op")
	noPKSecret := h.user("id-nopk", "nopk")
	adminSess := h.session("root")
	opSess := h.session("id-op")
	noPKSess := h.session("id-nopk")

	rp, opAuth, opCred, _ := testWA(t, h, "id-op", opSess)
	_, adminAuth, adminCred, adminCredID := testWA(t, h, "root", adminSess)

	// Prepare v2 rows + challenges + deny-all snapshot while the store is healthy.
	nVote := h.submitV2()
	if _, _, err := h.e.mutate(context.Background(), approvalKey(nVote), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	voteRow := readApproval(t, h.db, nVote)
	wGet := h.do("GET", "/ui/v2/request/"+voteRow.RecordHandle, opSess, nil)
	if wGet.Code != 200 {
		t.Fatalf("GET v2 detail = %d %s", wGet.Code, wGet.Body)
	}
	var detail struct {
		VoteChallenge struct {
			Challenge string `json:"challenge"`
		} `json:"vote_challenge"`
	}
	if err := json.Unmarshal(wGet.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	nCancel := h.submitV2()
	cancelRow := readApproval(t, h.db, nCancel)
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))

	// Mint 4 real single-use passkey assertions before injecting SQLite BUSY on UpdateCredential.
	votePayload := makeStepUpPayload(t, h, opSess, rp, opAuth, opCred)
	cancelPayload := makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred)
	denyAllPayload := makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred)
	delPayload := makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred)

	const wantFreshPasskeyBusy = "{\"error\":\"busy — retry with a fresh passkey check\"}\n"
	origStore := h.srv.Human.Auth.store
	h.srv.Human.Auth.store = busyUpdateCredentialStore{Store: h.db}

	// 1. v2 vote passkey busy -> 503 requiring fresh passkey check.
	if w := h.do("POST", "/ui/v2/request/"+voteRow.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        detail.VoteChallenge.Challenge,
		"step_up_webauthn": votePayload,
	}); w.Code != 503 || w.Body.String() != wantFreshPasskeyBusy {
		t.Fatalf("v2 vote passkey busy = %d %s, want 503 %s", w.Code, w.Body, wantFreshPasskeyBusy)
	}

	// 2. v2 cancel passkey busy -> 503 requiring fresh passkey check (grace NOT opened).
	if w := h.do("POST", "/ui/v2/request/"+cancelRow.RecordHandle+"/cancel", adminSess, map[string]any{
		"plan_hash":        cancelRow.Record.Header.PlanHash,
		"step_up_webauthn": cancelPayload,
	}); w.Code != 503 || w.Body.String() != wantFreshPasskeyBusy {
		t.Fatalf("v2 cancel passkey busy = %d %s, want 503 %s", w.Code, w.Body, wantFreshPasskeyBusy)
	}

	// 3. v2 deny-all confirm passkey busy -> 503 requiring fresh passkey check (snapshot preserved).
	if w := h.do("POST", "/ui/v2/deny-all/confirm", adminSess, map[string]any{
		"snapshot_id":      snap.SnapshotID,
		"challenge":        snap.Challenge,
		"step_up_webauthn": denyAllPayload,
	}); w.Code != 503 || w.Body.String() != wantFreshPasskeyBusy {
		t.Fatalf("deny-all passkey busy = %d %s, want 503 %s", w.Code, w.Body, wantFreshPasskeyBusy)
	}

	// 4. credential delete (requireFactorStepUp) passkey busy -> 503 requiring fresh passkey check.
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", adminCredID), adminSess, map[string]any{
		"step_up_webauthn": delPayload,
	}); w.Code != 503 || w.Body.String() != wantFreshPasskeyBusy {
		t.Fatalf("credential delete passkey busy = %d %s, want 503 %s", w.Code, w.Body, wantFreshPasskeyBusy)
	}

	// Restore normal store: the popped challenges MUST NOT replay (401), proving
	// why "busy — retry with a fresh passkey check" is required!
	h.srv.Human.Auth.store = origStore
	if w := h.do("POST", "/ui/v2/request/"+voteRow.RecordHandle+"/approve", opSess, map[string]any{
		"challenge":        detail.VoteChallenge.Challenge,
		"step_up_webauthn": votePayload,
	}); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatalf("replayed popped vote passkey challenge = %d %s, want 401 step-up required", w.Code, w.Body)
	}
	if w := h.do("POST", fmt.Sprintf("/auth/webauthn/credentials/%d/delete", adminCredID), adminSess, map[string]any{
		"step_up_webauthn": delPayload,
	}); w.Code != 401 || w.Body.String() != "{\"error\":\"factor step-up required\"}\n" {
		t.Fatalf("replayed popped delete passkey challenge = %d %s, want 401 factor step-up required", w.Code, w.Body)
	}
	// Snapshot survived busy confirm and confirms cleanly with a fresh passkey assertion.
	freshDenyAll := makeStepUpPayload(t, h, adminSess, rp, adminAuth, adminCred)
	res := decodeDenyAllConfirm(t, h.do("POST", "/ui/v2/deny-all/confirm", adminSess, map[string]any{
		"snapshot_id":      snap.SnapshotID,
		"challenge":        snap.Challenge,
		"step_up_webauthn": freshDenyAll,
	}))
	if res.Canceled != 2 {
		t.Fatalf("deny-all confirm after passkey busy = %+v, want Canceled=2", res)
	}

	// Dedicated "stepup_begin" rate-limit bucket: keep rate-limit tables across
	// requests, exhaust authRateMax (12) calls on POST /auth/webauthn/stepup/begin
	// (using noPKSess so all 12 reach the handler cleanly with 400 before call 13
	// hits 429 "too many authentication attempts"), then prove POST /auth/totp/enroll
	// (the "session" bucket) is NOT starved and returns 200!
	_ = opSecret
	h.keepLimits = true
	h.srv.Human.limitOnce.Do(func() {})
	h.srv.Human.initLimits()
	for i := 0; i < authRateMax; i++ {
		if w := h.do("POST", "/auth/webauthn/stepup/begin", noPKSess, map[string]string{}); w.Code != 400 {
			t.Fatalf("stepup/begin %d = %d %s, want 400", i+1, w.Code, w.Body)
		}
	}
	if w := h.do("POST", "/auth/webauthn/stepup/begin", noPKSess, map[string]string{}); w.Code != 429 || !bytes.Contains(w.Body.Bytes(), []byte("too many authentication attempts")) {
		t.Fatalf("stepup/begin %d = %d %s, want 429 rate-limit", authRateMax+1, w.Code, w.Body)
	}
	if w := h.do("POST", "/auth/totp/enroll", noPKSess, map[string]string{"current_totp": lockoutCode(t, noPKSecret, h.now)}); w.Code != 200 {
		t.Fatalf("totp/enroll after exhausting stepup_begin = %d %s, want 200 (separate bucket)", w.Code, w.Body)
	}
}
