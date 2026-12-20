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

// floodAddress is the i-th distinct IPv6 /64 prefix.
func floodAddress(i int) string {
	n := i + 1
	return fmt.Sprintf("[2001:db8:%x:%x::1]:40000", n>>16, n&0xffff)
}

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
	t.Parallel()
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
		{"register-begin", "flood-refuses-register-begin", func(now time.Time) *httptest.ResponseRecorder {
			return h.registerBegin(alice, lockoutCode(t, secret, now))
		}},
		{"enroll", "flood-refuses-enroll", func(now time.Time) *httptest.ResponseRecorder {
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
	t.Parallel()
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

// Public IPv6 clients are keyed by /64 so one /64 allocation cannot bypass the
// per-address sign-in limit by rotating interface identifiers (R-L5), while
// wrong-code audit logs keep the full client IP address.
func TestPublicLimiterKeysIPv6By64(t *testing.T) {
	t.Parallel()
	h := newLockoutHarness(t, filepath.Join(t.TempDir(), "ipv6.db"), lockoutStart())
	h.srv.Human.Cfg.TrustProxyHeaders = true
	h.keepLimits = true
	secret := h.user("id-audit", "audit")

	send := func(addr, xff, name, code string) int {
		r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"totp_code":%q}`, name, code)))
		r.RemoteAddr = addr
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		r.Header.Set("Origin", lockoutOrigin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		return w.Code
	}
	// Wrong code from an IPv6 host logs the full host address, not /64.
	if code := send("[2001:db8:aaaa:1::1234]:40000", "", "audit", wrongLockoutCode(t, secret, h.now)); code != http.StatusUnauthorized {
		t.Fatalf("audit wrong code = %d; want 401", code)
	}
	if lines := h.log.authLines(); len(lines) != 1 || !strings.Contains(lines[0], "ip=2001:db8:aaaa:1::1234 ") {
		t.Fatalf("wrong-code log lost IPv6 host bits: %v", lines)
	}
	// Remaining 11 requests from distinct IIDs in the same /64 exhaust the 12/min bucket.
	for i := 1; i < authRateMax; i++ {
		if code := send(fmt.Sprintf("[2001:db8:aaaa:1::%x]:40000", i+1), "", fmt.Sprintf("u-%d", i), "000000"); code != http.StatusUnauthorized {
			t.Fatalf("same /64 attempt %d = %d; want 401", i+1, code)
		}
	}
	if code := send("[2001:db8:aaaa:1::ffff]:40000", "", "u-over", "000000"); code != http.StatusTooManyRequests {
		t.Fatalf("13th attempt in same /64 = %d; want 429", code)
	}
	if code := send("[2001:db8:aaaa:2::1]:40000", "", "u-other", "000000"); code != http.StatusUnauthorized {
		t.Fatalf("first attempt from distinct /64 = %d; want 401", code)
	}
	// Zoned IPv6 shares its /64 bucket across interface IDs.
	for i := 0; i < authRateMax; i++ {
		if code := send(fmt.Sprintf("[fe80::%x%%eth0]:40000", i+1), "", fmt.Sprintf("z-%d", i), "000000"); code != http.StatusUnauthorized {
			t.Fatalf("zoned IPv6 attempt %d = %d; want 401", i+1, code)
		}
	}
	if code := send("[fe80::ffff%eth0]:40000", "", "z-over", "000000"); code != http.StatusTooManyRequests {
		t.Fatalf("13th zoned IPv6 attempt = %d; want 429", code)
	}
	// IPv4-mapped IPv6 shares the IPv4 bucket with its native IPv4 form.
	for i := 0; i < authRateMax; i++ {
		addr := "[::ffff:198.51.100.7]:40000"
		if i%2 == 1 {
			addr = "198.51.100.7:40000"
		}
		if code := send(addr, "", fmt.Sprintf("m-%d", i), "000000"); code != http.StatusUnauthorized {
			t.Fatalf("mapped IPv4 attempt %d = %d; want 401", i+1, code)
		}
	}
	if code := send("[::ffff:198.51.100.7]:40000", "", "m-over", "000000"); code != http.StatusTooManyRequests {
		t.Fatalf("13th mapped IPv4 attempt = %d; want 429", code)
	}
	// Zoned loopback peer honors X-Forwarded-For and keys IPv6 XFF by /64.
	for i := 0; i < authRateMax; i++ {
		if code := send("[::1%lo]:40000", fmt.Sprintf("2001:db8:bbbb:1::%x", i+1), fmt.Sprintf("x-%d", i), "000000"); code != http.StatusUnauthorized {
			t.Fatalf("XFF IPv6 attempt %d = %d; want 401", i+1, code)
		}
	}
	if code := send("[::1%lo]:40000", "2001:db8:bbbb:1::ffff", "x-over", "000000"); code != http.StatusTooManyRequests {
		t.Fatalf("13th XFF IPv6 attempt = %d; want 429", code)
	}
}

// Every signed-in step-up route enforces the per-account per-minute limit:
// 12 code-less requests answer 401 and the 13th answers 429 (ADM-L re-check P3-1).
func TestSignedInStepUpPerRouteLimit(t *testing.T) {
	t.Parallel()
	routes := []struct {
		name string
		send func(h *cancelStepUpHarness, opSess, adminSess, v1ID string, v2Num int) *httptest.ResponseRecorder
	}{
		{"vote", func(h *cancelStepUpHarness, opSess, _, _ string, _ int) *httptest.ResponseRecorder {
			return h.vote(opSess, "")
		}},
		{"policy-vote", func(h *cancelStepUpHarness, _, _, _ string, _ int) *httptest.ResponseRecorder {
			return h.policyVote("id-alice", "")
		}},
		{"cancel-v1", func(h *cancelStepUpHarness, _, adminSess, v1ID string, _ int) *httptest.ResponseRecorder {
			return h.cancelV1(adminSess, v1ID, "")
		}},
		{"cancel-v2", func(h *cancelStepUpHarness, _, adminSess, _ string, v2Num int) *httptest.ResponseRecorder {
			return h.cancelV2(adminSess, v2Num, "", "")
		}},
	}
	for _, tc := range routes {
		t.Run(tc.name, func(t *testing.T) {
			h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), tc.name+".db"), lockoutStart())
			h.admin()
			h.user("id-alice", "alice")
			opSess, adminSess := h.session("id-alice"), h.session("root")
			v1ID := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
			v2Num := h.submitV2()
			h.keepLimits = true

			for i := 1; i <= authRateMax; i++ {
				w := tc.send(h, opSess, adminSess, v1ID, v2Num)
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("%s attempt %d = %d %s; want 401", tc.name, i, w.Code, w.Body)
				}
			}
			w := tc.send(h, opSess, adminSess, v1ID, v2Num)
			if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "too many authentication attempts") {
				t.Fatalf("%s 13th attempt = %d %s; want 429 too many authentication attempts", tc.name, w.Code, w.Body)
			}
		})
	}
}
