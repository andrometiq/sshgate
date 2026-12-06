package hosted

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// The per-minute limiter keeps two tables. Strangers fill the public one;
// signed-in step-ups count in their own, one key per account and scope.

// floodAddress is the i-th distinct client address, as one IPv6 /64 holds.
func floodAddress(i int) string { return fmt.Sprintf("[2001:db8::%x]:40000", i+1) }

// strangerLogin is one sign-in request for an unknown name from address i.
// It leaves two keys in the public table: its address and its name.
func (h *lockoutHarness) strangerLogin(i int) int {
	h.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(fmt.Sprintf(`{"username":"stranger-%d","totp_code":"000000"}`, i)))
	r.RemoteAddr = floodAddress(i)
	r.Header.Set("Origin", lockoutOrigin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w.Code
}

// A stranger who fills the public table blocks new sign-ins for everyone
// while the flood lasts, and never a signed-in person's step-up (R-L5b).
// Measured before the fix: after 2,047 such requests a deny answered 200,
// after 2,048 it answered 429.
func TestSignInFloodLeavesSignedInStepUps(t *testing.T) {
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "flood.db"), lockoutStart())
	h.admin()
	secret := h.user("id-alice", "alice")
	alice, root := h.session("id-alice"), h.session("root")
	pending := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	h.keepLimits = true

	full := authRateEntries / 2
	for i := 0; i < full; i++ {
		if code := h.strangerLogin(i); code != http.StatusUnauthorized {
			t.Fatalf("stranger %d = %d before the table was full", i, code)
		}
	}
	if code := h.strangerLogin(full); code != http.StatusTooManyRequests {
		t.Fatalf("stranger %d = %d: the public table is not full", full, code)
	}
	if w := h.login("alice", lockoutCode(t, secret, h.now)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a new sign-in during the flood = %d %s", w.Code, w.Body)
	}

	// enroll is last: it replaces alice's factor.
	for _, route := range []struct {
		name   string
		marker string
		send   func(now time.Time) *httptest.ResponseRecorder
	}{
		{"deny", "flood-refuses-vote", func(now time.Time) *httptest.ResponseRecorder {
			return h.vote(alice, lockoutCode(t, secret, now))
		}},
		{"policy-vote", "flood-refuses-policy-vote", func(now time.Time) *httptest.ResponseRecorder {
			return h.policyVote("id-alice", lockoutCode(t, secret, now))
		}},
		{"cancel", "flood-refuses-cancel", func(now time.Time) *httptest.ResponseRecorder {
			return h.cancelV1(root, pending, lockoutCode(t, h.secret, now))
		}},
		{"register-begin", "flood-refuses-session", func(now time.Time) *httptest.ResponseRecorder {
			return h.registerBegin(alice, lockoutCode(t, secret, now))
		}},
		{"enroll", "flood-refuses-session", func(now time.Time) *httptest.ResponseRecorder {
			return h.enroll(alice, lockoutCode(t, secret, now))
		}},
	} {
		// Every route is tried, so a refusal names each route that fell.
		h.now = h.now.Add(30 * time.Second)
		w := route.send(h.now)
		if w.Code == http.StatusTooManyRequests {
			t.Logf("%s during the flood = %d %s", route.name, w.Code, w.Body)
			t.Error("MUTATION-EFFECT " + route.marker)
			continue
		}
		if w.Code != http.StatusOK {
			t.Fatalf("%s with a right code during the flood = %d %s", route.name, w.Code, w.Body)
		}
	}
	if got := h.legacyState(pending); !t.Failed() && got != "denied/canceled" {
		t.Fatalf("the cancel left %s", got)
	}
}

// One signed-in account sending from many addresses adds one key per scope,
// so it cannot fill the signed-in table and refuse anyone else's step-up.
func TestSignedInLimitKeysTheAccount(t *testing.T) {
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "keys.db"), lockoutStart())
	h.user("id-mallory", "mallory")
	secret := h.user("id-alice", "alice")
	mallory, alice := h.session("id-mallory"), h.session("id-alice")
	h.keepLimits = true

	codes := map[int]int{}
	for i := 0; i <= authRateEntries; i++ {
		r := h.request(http.MethodPost, "/auth/totp/enroll", mallory, map[string]string{"current_totp": ""})
		r.RemoteAddr = floodAddress(i)
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		codes[w.Code]++
	}
	h.now = h.now.Add(30 * time.Second)
	if w := h.vote(alice, lockoutCode(t, secret, h.now)); w.Code != http.StatusOK {
		t.Logf("alice's deny after mallory's %d requests = %d %s (answers %v)", authRateEntries+1, w.Code, w.Body, codes)
		t.Fatal("MUTATION-EFFECT signedin-keyed-by-address")
	}
	if codes[http.StatusUnauthorized] != authRateMax || codes[http.StatusTooManyRequests] != authRateEntries+1-authRateMax {
		t.Fatalf("mallory's answers = %v, want %d x 401 then 429", codes, authRateMax)
	}
}
