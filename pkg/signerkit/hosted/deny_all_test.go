package hosted

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

func (h *cancelStepUpHarness) denyAllSnapshot(session string) *httptest.ResponseRecorder {
	return h.do("POST", "/ui/v2/deny-all/snapshot", session, map[string]string{})
}

func (h *cancelStepUpHarness) denyAllConfirm(session, snapID, challenge, code string) *httptest.ResponseRecorder {
	body := map[string]string{"snapshot_id": snapID, "challenge": challenge}
	if code != "" {
		body["step_up_totp"] = code
	}
	return h.do("POST", "/ui/v2/deny-all/confirm", session, body)
}

func decodeDenyAllSnapshot(t *testing.T, w *httptest.ResponseRecorder) denyAllSnapshotResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("deny-all snapshot = %d %s, want 200", w.Code, w.Body)
	}
	var resp denyAllSnapshotResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode snapshot: %v (%s)", err, w.Body)
	}
	return resp
}

func decodeDenyAllConfirm(t *testing.T, w *httptest.ResponseRecorder) denyAllConfirmResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("deny-all confirm = %d %s, want 200", w.Code, w.Body)
	}
	var resp denyAllConfirmResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode confirm: %v (%s)", err, w.Body)
	}
	return resp
}

func submitV2ForClient(t *testing.T, e *ApprovalV2Engine, client string, n int) sqlitestore.V2Key {
	t.Helper()
	draft := approvalDraftAt(n, e.now().Wall)
	if _, err := e.Submit(context.Background(), client, "local-uid:1000", draft); err != nil {
		t.Fatalf("submit %s/%d: %v", client, n, err)
	}
	return sqlitestore.V2Key{ClientID: client, SubPrincipal: "local-uid:1000", RequestID: draft.RequestID}
}

func TestHostedDenyAllAdminOnlyAndViewerHint(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all.db"), lockoutStart())
	h.admin()
	opSecret := h.user("id-op", "op")
	adminSess := h.session("root")
	opSess := h.session("id-op")
	h.submitV2()

	// /ui/pending surfaces viewer_can_cancel per role.
	for _, tc := range []struct {
		name string
		sess string
		want bool
	}{
		{"admin", adminSess, true},
		{"operator", opSess, false},
	} {
		w := h.do("GET", "/ui/pending", tc.sess, nil)
		if w.Code != 200 {
			t.Fatalf("%s /ui/pending = %d %s", tc.name, w.Code, w.Body)
		}
		var body struct {
			ViewerCanCancel bool `json:"viewer_can_cancel"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.ViewerCanCancel != tc.want {
			t.Fatalf("%s viewer_can_cancel = %v, want %v (%s)", tc.name, body.ViewerCanCancel, tc.want, w.Body)
		}
	}

	// Operator is refused 403 on both routes without touching DB or spending TOTP.
	before := dbSnapshot(t, h.db)
	if w := h.denyAllSnapshot(opSess); w.Code != 403 || !bytes.Contains(w.Body.Bytes(), []byte("admin role required")) {
		t.Fatalf("operator snapshot = %d %s", w.Code, w.Body)
	}
	if w := h.denyAllConfirm(opSess, "snap", "chal", lockoutCode(t, opSecret, h.now)); w.Code != 403 {
		t.Fatalf("operator confirm = %d %s", w.Code, w.Body)
	}
	if lockoutLastStep(t, h.db, "id-op") != "-1" || dbSnapshot(t, h.db) != before {
		t.Fatal("operator deny-all attempt mutated DB or spent TOTP")
	}

	// Admin snapshot succeeds with zero DB writes.
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))
	if len(snap.Items) != 1 || snap.SnapshotID == "" || snap.Challenge == "" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if dbSnapshot(t, h.db) != before {
		t.Fatal("snapshot mutated the database")
	}
}

func TestHostedDenyAllEmptyV1CountAndSnapshotBound(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all.db"), lockoutStart())
	h.admin()
	h.srv.Human.Cfg.RequireStepUp = false
	adminSess := h.session("root")

	v1A := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	v1B := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))

	// Zero v2 pending: 409 with v1_pending_count = 2 and no snapshot stored.
	w := h.denyAllSnapshot(adminSess)
	if w.Code != 409 {
		t.Fatalf("empty snapshot = %d %s, want 409", w.Code, w.Body)
	}
	var emptyResp struct {
		Error          string `json:"error"`
		V1PendingCount int    `json:"v1_pending_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &emptyResp); err != nil || emptyResp.Error != "nothing pending" || emptyResp.V1PendingCount != 2 {
		t.Fatalf("empty snapshot body = %+v (%s)", emptyResp, w.Body)
	}

	// Submit 2 v2 rows, snapshot, then submit a 3rd v2 row AFTER the snapshot.
	n1 := h.submitV2()
	n2 := h.submitV2()
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))
	if len(snap.Items) != 2 || snap.V1PendingCount != 2 {
		t.Fatalf("snapshot items=%d v1=%d, want 2, 2", len(snap.Items), snap.V1PendingCount)
	}
	n3 := h.submitV2()

	res := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, ""))
	if res.Canceled != 2 || res.NotAttempted != 0 || res.Unknown != 0 || len(res.Results) != 2 {
		t.Fatalf("confirm = %+v", res)
	}
	if h.v2Status(n1) != string(ap.ApprovalCanceled)+"/root" || h.v2Status(n2) != string(ap.ApprovalCanceled)+"/root" {
		t.Fatalf("snapshotted items not canceled: %s, %s", h.v2Status(n1), h.v2Status(n2))
	}
	// Item submitted after snapshot and both v1 legacy items stay pending!
	if h.v2Status(n3) != "pending" {
		t.Fatalf("post-snapshot item was canceled: %s", h.v2Status(n3))
	}
	if h.legacyState(v1A) != "pending/" || h.legacyState(v1B) != "pending/" {
		t.Fatalf("legacy v1 items were touched: %s, %s", h.legacyState(v1A), h.legacyState(v1B))
	}
}

func TestHostedDenyAllPaginatesPastExpiredRowsAndCapsOver256(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-cap.db"), lockoutStart())
	h.admin()
	h.srv.Human.Cfg.RequireStepUp = false
	adminSess := h.session("root")

	// Create 260 pending v2 rows across 3 clients (respecting per-principal cap 100),
	// then advance the fake clock past ValidityMin WITHOUT running background tick,
	// so all 260 remain decision_status IS NULL in SQLite.
	seq := 1
	for c := 0; c < 3; c++ {
		count := 90
		if c == 2 {
			count = 80
		}
		client := fmt.Sprintf("expired-client-%d", c)
		for i := 0; i < count; i++ {
			submitV2ForClient(t, h.e, client, seq)
			seq++
		}
	}
	h.clock.Advance(ap.ValidityMin + time.Minute)

	// Submit 2 live v2 rows after expiry.
	live1 := submitV2ForClient(t, h.e, "live-client-0", seq)
	seq++
	live2 := submitV2ForClient(t, h.e, "live-client-0", seq)
	seq++

	// Snapshot must paginate past all 260 expired rows and return ONLY the 2 live items.
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))
	if len(snap.Items) != 2 {
		t.Fatalf("live items = %d, want 2", len(snap.Items))
	}
	if snap.Items[0].RequestID != live1.RequestID || snap.Items[1].RequestID != live2.RequestID {
		t.Fatalf("live IDs = %q, %q; want %q, %q", snap.Items[0].RequestID, snap.Items[1].RequestID, live1.RequestID, live2.RequestID)
	}

	// Now add 255 more live rows (total 257 > 256) across distinct clients.
	// Note: expired rows still have decision_status IS NULL so admit counts them;
	// use a fresh DB for the >256 live cap test so global quota (1000) is clean.
	h2 := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-over256.db"), lockoutStart())
	h2.admin()
	h2.srv.Human.Cfg.RequireStepUp = false
	admin2 := h2.session("root")
	h2.legacyRow(store.StatusPending, h2.now.Add(time.Hour))
	n := 1
	for c := 0; c < 3; c++ {
		count := 90
		if c == 2 {
			count = 77 // 90 + 90 + 77 = 257 live v2 rows
		}
		client := fmt.Sprintf("live-cap-%d", c)
		for i := 0; i < count; i++ {
			submitV2ForClient(t, h2.e, client, n)
			n++
		}
	}
	w := h2.denyAllSnapshot(admin2)
	if w.Code != 409 {
		t.Fatalf(">256 live snapshot = %d %s, want 409", w.Code, w.Body)
	}
	var overResp struct {
		Error          string `json:"error"`
		V1PendingCount int    `json:"v1_pending_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &overResp); err != nil || overResp.Error != "too many pending approvals; cancel individually" || overResp.V1PendingCount != 1 {
		t.Fatalf(">256 body = %+v (%s)", overResp, w.Body)
	}
}

func TestHostedDenyAllFreshStepUpNeverUsesCancelGraceAndPreservesSnapshotOnFailure(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-stepup.db"), lockoutStart())
	h.admin()
	h.srv.Human.denyAll.now = func() time.Time { return h.now }
	adminSess := h.session("root")

	// Open cancelGrace via a single-item cancel.
	single := h.submitV2()
	if w := h.cancelV2(adminSess, single, "", h.code()); w.Code != 200 {
		t.Fatalf("seed single cancel = %d %s", w.Code, w.Body)
	}
	// Verify cancelGrace IS live (second single cancel succeeds without code).
	single2 := h.submitV2()
	if w := h.cancelV2(adminSess, single2, "", ""); w.Code != 200 {
		t.Fatalf("second single cancel under grace = %d %s", w.Code, w.Body)
	}

	// Now arm a deny-all snapshot for 2 new rows.
	n1 := h.submitV2()
	n2 := h.submitV2()
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))

	// Confirm WITHOUT code MUST be refused 401 despite live cancelGrace!
	w := h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, "")
	if w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatalf("confirm without code under cancelGrace = %d %s, want 401 step-up required", w.Code, w.Body)
	}
	if h.v2Status(n1) != "pending" || h.v2Status(n2) != "pending" {
		t.Fatal("failed step-up modified pending rows")
	}

	// Wrong code returns 401 and STILL leaves the snapshot intact.
	if w := h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, h.wrong()); w.Code != 401 || w.Body.String() != stepUpBody {
		t.Fatalf("confirm wrong code = %d %s", w.Code, w.Body)
	}

	// Busy TOTP store returns 503 and STILL leaves the snapshot intact.
	origStore := h.srv.Human.Auth.store
	h.srv.Human.Auth.store = cancelBusyAttemptStore{Store: h.db}
	if w := h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, h.code()); w.Code != 503 || w.Body.String() != cancelBusyBody {
		t.Fatalf("busy confirm = %d %s", w.Code, w.Body)
	}
	h.srv.Human.Auth.store = origStore

	// Advance 30s for a fresh TOTP step; the SAME snapshot now confirms cleanly!
	h.now = h.now.Add(30 * time.Second)
	res := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, h.code()))
	if res.Canceled != 2 || res.NotAttempted != 0 || res.Unknown != 0 {
		t.Fatalf("confirm after retry = %+v", res)
	}

	// Replay of the same snapshot returns 409 BEFORE spending TOTP!
	h.now = h.now.Add(30 * time.Second)
	beforeStep := h.lastStep()
	if w := h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, h.code()); w.Code != 409 {
		t.Fatalf("replay confirm = %d %s, want 409", w.Code, w.Body)
	}
	if h.lastStep() != beforeStep {
		t.Fatal("replayed snapshot spent a TOTP step")
	}
}

func TestHostedDenyAllSnapshotBindingExpiryRateBucketAndNoEviction(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-bind.db"), lockoutStart())
	h.admin()
	if err := h.db.CreateUser(context.Background(), &store.User{ID: "root2", Username: "root2", Role: "admin", CreatedAt: h.now}); err != nil {
		t.Fatal(err)
	}
	h.srv.Human.denyAll.now = func() time.Time { return h.now }
	sess1 := h.session("root")
	sess1b := h.session("root")
	sess2 := h.session("root2")
	h.submitV2()

	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(sess1))
	beforeStep := h.lastStep()

	// Wrong challenge, wrong session (same user), wrong admin, missing fields -> no TOTP spent.
	if w := h.denyAllConfirm(sess1, snap.SnapshotID, "wrong-challenge", h.code()); w.Code != 409 {
		t.Fatalf("wrong challenge = %d %s", w.Code, w.Body)
	}
	if w := h.denyAllConfirm(sess1b, snap.SnapshotID, snap.Challenge, h.code()); w.Code != 409 {
		t.Fatalf("wrong session = %d %s", w.Code, w.Body)
	}
	if w := h.denyAllConfirm(sess2, snap.SnapshotID, snap.Challenge, h.code()); w.Code != 409 {
		t.Fatalf("wrong admin = %d %s", w.Code, w.Body)
	}
	if w := h.denyAllConfirm(sess1, "", snap.Challenge, h.code()); w.Code != 400 {
		t.Fatalf("empty snapshot_id = %d %s", w.Code, w.Body)
	}
	if h.lastStep() != beforeStep {
		t.Fatal("rejected snapshot check spent TOTP")
	}

	// Expiry after 5 minutes rejects before step-up.
	h.now = h.now.Add(hostedDenyAllTTL + time.Second)
	if w := h.denyAllConfirm(sess1, snap.SnapshotID, snap.Challenge, h.code()); w.Code != 409 {
		t.Fatalf("expired snapshot = %d %s", w.Code, w.Body)
	}
	if h.lastStep() != beforeStep {
		t.Fatal("expired snapshot spent TOTP")
	}

	// Dedicated rate-limit bucket + no cross-admin eviction:
	// Create 1 snapshot on sess2, then fill global snapshot cap (64) across distinct sessions.
	// Admin sess2's live snapshot must NEVER be evicted, and further puts fail closed 429.
	h.srv.Human.Cfg.RequireStepUp = false
	protectedSnap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(sess2))
	for i := 0; i < hostedDenyAllMaxSnapshots-1; i++ {
		_, _, _, ok, err := h.srv.Human.denyAll.put(fmt.Sprintf("other-sess-%d", i), "root", h.e, []denyAllSnapshotItem{{Handle: "H"}})
		if err != nil || !ok {
			t.Fatalf("fill slot %d: ok=%v err=%v", i, ok, err)
		}
	}
	// Next snapshot must fail closed 429 and NOT evict protectedSnap.
	if w := h.denyAllSnapshot(sess1); w.Code != 429 {
		t.Fatalf("global full snapshot = %d %s, want 429", w.Code, w.Body)
	}
	if _, ok := h.srv.Human.denyAll.peek(protectedSnap.SnapshotID, sess2, "root2", h.e, protectedSnap.Challenge); !ok {
		t.Fatal("global snapshot cap evicted another admin's live snapshot")
	}

	// Snapshot rate limit (deny_all_snapshot) does not starve vote step-up.
	h3 := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-rl.db"), lockoutStart())
	h3.keepLimits = true
	h3.srv.Human.limitOnce.Do(func() {})
	h3.srv.Human.initLimits()
	h3.admin()
	h3.submitV2()
	admin3 := h3.session("root")
	var lastSnap denyAllSnapshotResponse
	for i := 0; i < authRateMax; i++ {
		w := h3.denyAllSnapshot(admin3)
		if i < hostedDenyAllMaxPerSession {
			lastSnap = decodeDenyAllSnapshot(t, w)
		} else if w.Code != 429 || !strings.Contains(w.Body.String(), "too many pending snapshots") {
			t.Fatalf("per-session cap %d = %d %s", i, w.Code, w.Body)
		}
	}
	// 13th snapshot hits the deny_all_snapshot rate limiter (429).
	if w := h3.denyAllSnapshot(admin3); w.Code != 429 || !strings.Contains(w.Body.String(), "too many authentication attempts") {
		t.Fatalf("rate-limited snapshot = %d %s, want 429 rate-limit", w.Code, w.Body)
	}
	// Confirm still uses the independent "vote" bucket and succeeds!
	res := decodeDenyAllConfirm(t, h3.denyAllConfirm(admin3, lastSnap.SnapshotID, lastSnap.Challenge, h3.code()))
	if res.Canceled != 1 {
		t.Fatalf("confirm after snapshot RL = %+v", res)
	}
}

type denyAllFaultStore struct {
	ApprovalV2Store
	onBegin func(call int32) error
	calls   atomic.Int32
}

func (s *denyAllFaultStore) BeginV2(ctx context.Context) (*sql.Tx, error) {
	n := s.calls.Add(1)
	if s.onBegin != nil {
		if err := s.onBegin(n); err != nil {
			return nil, err
		}
	}
	return s.ApprovalV2Store.BeginV2(ctx)
}

func TestHostedDenyAllPerItemOutcomesAndRoleRevocationBreak(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "deny-all-partial.db"), lockoutStart())
	h.admin()
	h.srv.Human.Cfg.RequireStepUp = false
	adminSess := h.session("root")

	n1 := h.submitV2()
	n2 := h.submitV2()
	n3 := h.submitV2()
	snap := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))

	// Resolve n2 before confirm -> n1 & n3 canceled, n2 already_resolved.
	approvalDeny(t, h.e, h.db, n2)
	res := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap.SnapshotID, snap.Challenge, ""))
	if res.Canceled != 2 || res.NotAttempted != 1 || res.Unknown != 0 || len(res.Results) != 3 {
		t.Fatalf("mixed confirm = %+v", res)
	}
	if res.Results[0].Outcome != "canceled" || res.Results[1].Outcome != "not_attempted" || res.Results[1].Reason != "already_resolved" || res.Results[2].Outcome != "canceled" {
		t.Fatalf("mixed results = %+v", res.Results)
	}
	if h.v2Status(n1) != string(ap.ApprovalCanceled)+"/root" || h.v2Status(n2) != string(ap.ApprovalDenied)+"/operator" || h.v2Status(n3) != string(ap.ApprovalCanceled)+"/root" {
		t.Fatalf("statuses: %s, %s, %s", h.v2Status(n1), h.v2Status(n2), h.v2Status(n3))
	}

	// Fault injection on item 2 (busy) and item 3 (commit uncertain):
	// item 1 stays canceled, item 2 is not_attempted/busy, item 3 is unknown/storage_uncertain.
	n4 := h.submitV2()
	n5 := h.submitV2()
	n6 := h.submitV2()
	snap2 := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess))
	faultStore := &denyAllFaultStore{
		ApprovalV2Store: h.db,
		onBegin: func(call int32) error {
			if call == 2 {
				return approvalBusy(5)
			}
			return nil
		},
	}
	origStore := h.e.config.Store
	origCommit := h.e.commit
	var commitCalls atomic.Int32
	h.e.config.Store = faultStore
	h.e.commit = func(tx *sql.Tx) error {
		if commitCalls.Add(1) == 2 {
			_ = tx.Rollback()
			return fmt.Errorf("injected commit failure")
		}
		return origCommit(tx)
	}
	res2 := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap2.SnapshotID, snap2.Challenge, ""))
	h.e.config.Store = origStore
	h.e.commit = origCommit
	if res2.Canceled != 1 || res2.NotAttempted != 1 || res2.Unknown != 1 || len(res2.Results) != 3 {
		t.Fatalf("fault confirm = %+v", res2)
	}
	if res2.Results[0].Outcome != "canceled" || res2.Results[1].Outcome != "not_attempted" || res2.Results[1].Reason != "busy" || res2.Results[2].Outcome != "unknown" || res2.Results[2].Reason != "storage_uncertain" {
		t.Fatalf("fault results = %+v", res2.Results)
	}
	if h.v2Status(n4) != string(ap.ApprovalCanceled)+"/root" || h.v2Status(n5) != "pending" || h.v2Status(n6) != "pending" {
		t.Fatalf("post-fault statuses: %s, %s, %s", h.v2Status(n4), h.v2Status(n5), h.v2Status(n6))
	}

	// Mid-batch role revocation: after item 1 commits, demote root -> operator;
	// items 2..N must be marked not_attempted/unavailable and stop immediately.
	n7 := h.submitV2()
	snap3 := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess)) // contains n5, n6, n7
	if len(snap3.Items) != 3 {
		t.Fatalf("snap3 len = %d, want 3", len(snap3.Items))
	}
	var beginCount atomic.Int32
	h.e.config.Store = &denyAllFaultStore{
		ApprovalV2Store: h.db,
		onBegin: func(call int32) error {
			beginCount.Add(1)
			if call == 2 {
				h.setRole("root", "operator")
			}
			return nil
		},
	}
	res3 := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap3.SnapshotID, snap3.Challenge, ""))
	h.e.config.Store = origStore
	if res3.Canceled != 1 || res3.NotAttempted != 2 || res3.Unknown != 0 || len(res3.Results) != 3 {
		t.Fatalf("role-revoke confirm = %+v", res3)
	}
	if res3.Results[0].Outcome != "canceled" || res3.Results[1].Reason != "unavailable" || res3.Results[2].Reason != "unavailable" {
		t.Fatalf("role-revoke results = %+v", res3.Results)
	}
	// Must have stopped after item 2 hit errCancelAdminRole — never began a 3rd transaction!
	if got := beginCount.Load(); got != 2 {
		t.Fatalf("transactions attempted after role revocation = %d, want 2", got)
	}
	if h.v2Status(n7) != "pending" {
		t.Fatalf("item 3 should remain pending after role revocation, got %s", h.v2Status(n7))
	}

	// Request context cancellation mid-batch still returns 200 with remaining
	// unstarted items classified not_attempted/unavailable.
	h.setRole("root", "admin")
	snap4 := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess)) // n6, n7
	if len(snap4.Items) != 2 {
		t.Fatalf("snap4 len = %d, want 2", len(snap4.Items))
	}
	reqCtx, cancelReq := context.WithCancel(context.Background())
	h.e.commit = func(tx *sql.Tx) error {
		err := origCommit(tx)
		cancelReq()
		return err
	}
	req := h.request("POST", "/ui/v2/deny-all/confirm", adminSess, map[string]string{
		"snapshot_id": snap4.SnapshotID,
		"challenge":   snap4.Challenge,
	}).WithContext(reqCtx)
	w4 := httptest.NewRecorder()
	h.srv.ServeHTTP(w4, req)
	h.e.commit = origCommit
	res4 := decodeDenyAllConfirm(t, w4)
	if res4.Canceled != 1 || res4.NotAttempted != 1 || res4.Unknown != 0 || res4.Results[0].Outcome != "canceled" || res4.Results[1].Reason != "unavailable" {
		t.Fatalf("canceled-ctx confirm = %+v", res4)
	}

	// Internal confirm loop budget stops starting further items well before
	// http.Server.WriteTimeout (90s) and returns HTTP 200 with remaining items
	// marked not_attempted/unavailable without starting their transactions.
	n8 := h.submitV2()
	snap5 := decodeDenyAllSnapshot(t, h.denyAllSnapshot(adminSess)) // n7, n8
	if len(snap5.Items) != 2 {
		t.Fatalf("snap5 len = %d, want 2", len(snap5.Items))
	}
	origBudget := h.srv.Human.denyAll.loopBudget
	h.srv.Human.denyAll.loopBudget = 20 * time.Millisecond
	t.Cleanup(func() { h.srv.Human.denyAll.loopBudget = origBudget })
	var budgetBegins atomic.Int32
	h.e.config.Store = &denyAllFaultStore{
		ApprovalV2Store: h.db,
		onBegin: func(_ int32) error {
			budgetBegins.Add(1)
			return nil
		},
	}
	h.e.commit = func(tx *sql.Tx) error {
		err := origCommit(tx)
		time.Sleep(30 * time.Millisecond)
		return err
	}
	res5 := decodeDenyAllConfirm(t, h.denyAllConfirm(adminSess, snap5.SnapshotID, snap5.Challenge, ""))
	h.e.config.Store = origStore
	h.e.commit = origCommit
	h.srv.Human.denyAll.loopBudget = origBudget
	if res5.Canceled != 1 || res5.NotAttempted != 1 || res5.Unknown != 0 || res5.Results[0].Outcome != "canceled" || res5.Results[1].Outcome != "not_attempted" || res5.Results[1].Reason != "unavailable" {
		t.Fatalf("loop-budget confirm = %+v", res5)
	}
	if got := budgetBegins.Load(); got != 1 {
		t.Fatalf("loop-budget transactions attempted = %d, want 1", got)
	}
	if h.v2Status(n8) != "pending" {
		t.Fatalf("item 2 after loop-budget cutoff = %s, want pending", h.v2Status(n8))
	}
}
