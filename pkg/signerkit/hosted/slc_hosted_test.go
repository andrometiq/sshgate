package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type slcHostedFixture struct {
	s     *Server
	e     *ApprovalV2Engine
	db    *sqlitestore.DB
	clock *elapsedtest.Fake
	pub   ed25519.PublicKey
	core  *signerkit.Service
}

func newSLCHostedFixture(t *testing.T, file bool) *slcHostedFixture {
	t.Helper()
	e, db, clock := approvalEngineFixture(t, file)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: priv, Audit: signerkit.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	e.config.Minter = ApprovalV2Minter{Core: core}
	s, _, _, _ := voteChallengeFixture(t, false)
	s.APIKey = "secret"
	s.Human.Store = db
	s.Human.Auth.now = func() time.Time { return clock.Wall() }
	s.Human.ordinaryEngine = func() *ApprovalV2Engine { return e }
	s.MachineClientID = "client"
	if err := s.AttachApprovals(e); err != nil {
		t.Fatal(err)
	}
	createCancelAdmin(t, db)
	alignVoteSession(s, context.Background(), clock.Wall())
	return &slcHostedFixture{s: s, e: e, db: db, clock: clock, pub: pub, core: core}
}

func pickupApprovalDraft(id int) ap.ApprovalDraft {
	d := approvalDraft(id)
	d.MintAtPickup = true
	return d
}

func (f *slcHostedFixture) submitAndAssist(t *testing.T, id int, pickup bool) *sqlitestore.V2Row {
	t.Helper()
	d := approvalDraft(id)
	if pickup {
		d.MintAtPickup = true
	}
	d.SubmitNotAfter = f.clock.Wall().Add(ap.ValidityMin)
	if _, err := f.e.Submit(context.Background(), "client", "", d); err != nil {
		t.Fatalf("submit %d: %v", id, err)
	}
	if _, _, err := f.e.mutate(context.Background(), approvalKey(id), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatalf("assist %d: %v", id, err)
	}
	return readApproval(t, f.db, id)
}

func (f *slcHostedFixture) getDetail(t *testing.T, handle string) map[string]json.RawMessage {
	t.Helper()
	alignVoteSession(f.s, context.Background(), f.clock.Wall())
	return listJSON(t, f.s, "/ui/v2/request/"+handle)
}

func (f *slcHostedFixture) voteWithCap(t *testing.T, handle, decision string, capSec int) *httptest.ResponseRecorder {
	t.Helper()
	alignVoteSession(f.s, context.Background(), f.clock.Wall())
	detail := f.getDetail(t, handle)
	var ch voteChallenge
	if err := json.Unmarshal(detail["vote_challenge"], &ch); err != nil {
		t.Fatal(err)
	}
	body := voteRequest{Challenge: ch.Challenge, ValidityCapSeconds: capSec}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/ui/v2/request/"+handle+"/"+decision, bytes.NewReader(data))
	r.Header.Set("Origin", "https://localhost")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: f.s.Human.Auth.store.(*voteSessionStore).session.ID})
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	return w
}

func (f *slcHostedFixture) flushRecord(t *testing.T, id int) {
	t.Helper()
	row := readApproval(t, f.db, id)
	if _, _, err := f.e.mutate(context.Background(), approvalKey(id), ap.Flush{Through: row.Record.Header.OutboxSeq}, ap.Inputs{}); err != nil {
		t.Fatalf("flush %d: %v", id, err)
	}
}

func (f *slcHostedFixture) claimHTTP(t *testing.T, id int) *httptest.ResponseRecorder {
	t.Helper()
	row := readApproval(t, f.db, id)
	tok := statetest.Token(statetest.ID(id))
	body := approvalHTTPBody(t, aw.HostedClaimBody{
		ApprovalProto: 1,
		ClaimToken:    hex.EncodeToString(tok[:]),
		PlanHash:      row.Record.Header.PlanHash,
	})
	return approvalHTTPRequest(f.s, "POST", aw.HostedRoot+"/"+statetest.ID(id)+"/claim", body)
}

func (f *slcHostedFixture) revokeHTTP(t *testing.T, user, handle string, body any) *httptest.ResponseRecorder {
	t.Helper()
	alignVoteSession(f.s, context.Background(), f.clock.Wall())
	return cancelHTTP(t, f.s, user, "/ui/v2/request/"+handle+"/revoke", body)
}

// TestHostedPickupClaimFixedClockAndCap verifies S7 pickup minting at Claim
// time, validity cap plumbing through handleVote -> Decision -> ApprovalV2Minter
// -> envelope Exp-TS, hosted Claim wire fields, and detail JSON fields (while
// keeping legacy detail JSON free of v0.4 fields).
func TestHostedPickupClaimFixedClockAndCap(t *testing.T) {
	t.Parallel()
	f := newSLCHostedFixture(t, false)
	keys, err := keyset.FromLegacyPubKey(f.pub)
	if err != nil {
		t.Fatal(err)
	}
	var rec2 ap.R1
	var claimAt2 time.Time

	t.Run("pickup_claim_and_cap_15", func(t *testing.T) {
		// Record 1: uncapped pickup record.
		r1 := f.submitAndAssist(t, 1, true)
		d1 := f.getDetail(t, r1.RecordHandle)
		if string(d1["pickup_seconds"]) != "60" {
			t.Fatalf("pickup detail missing pickup_seconds=60: %s", d1["pickup_seconds"])
		}
		for _, absent := range []string{"validity_cap_seconds", "minted_at", "revoked_at"} {
			if _, ok := d1[absent]; ok {
				t.Fatalf("unexpected field %q before approve/claim: %s", absent, d1[absent])
			}
		}
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve pickup 1: %d %s", w.Code, w.Body)
		}
		decided1 := readApproval(t, f.db, 1).Record.Header.Decision.DecidedAt
		f.flushRecord(t, 1)

		// Advance 50s inside the 60s pickup window, then Claim via HTTP.
		f.clock.Advance(50 * time.Second)
		claimAt1 := f.clock.Wall().Truncate(time.Second)
		w1 := f.claimHTTP(t, 1)
		resp1 := approvalHTTPResponse(t, aw.KindClaim, w1)
		if resp1.Claim == nil || resp1.Claim.Status != ap.ClaimSignatures {
			t.Fatalf("claim 1: %+v", resp1.Claim)
		}
		if resp1.Claim.DecidedAt == nil || !resp1.Claim.DecidedAt.Equal(decided1) {
			t.Fatalf("claim 1 decided_at = %v, want %v", resp1.Claim.DecidedAt, decided1)
		}
		if resp1.Claim.SignedAt == nil || !resp1.Claim.SignedAt.Equal(claimAt1) {
			t.Fatalf("claim 1 signed_at = %v, want %v", resp1.Claim.SignedAt, claimAt1)
		}
		if resp1.Claim.ValidityCapSeconds != 0 {
			t.Fatalf("claim 1 validity_cap_seconds = %d, want 0", resp1.Claim.ValidityCapSeconds)
		}
		_, payload1, err := sigwire.DecodeSigned(resp1.Claim.Signatures[0])
		if err != nil {
			t.Fatalf("decode sig 1: %v", err)
		}
		if payload1.TS != claimAt1.Unix() || payload1.Exp != claimAt1.Unix()+60 {
			t.Fatalf("sig 1 ts/exp = (%d, %d), want (%d, %d)", payload1.TS, payload1.Exp, claimAt1.Unix(), claimAt1.Unix()+60)
		}
		step1 := readApproval(t, f.db, 1).Record.Payload.Plan.CommandJob.Steps[0]
		if verified, err := gate.VerifyKeyset(resp1.Claim.Signatures[0], keys, claimAt1.Add(30*time.Second), []string{step1.Target.TrustedHostFingerprint}, step1.Target.ResolvedUser); err != nil || verified.Cmd != step1.ExactCommand {
			t.Fatalf("gate verify 1: %q %v", verified.Cmd, err)
		}
		// Detail JSON now carries minted_at.
		d1After := f.getDetail(t, r1.RecordHandle)
		var minted1 time.Time
		if err := json.Unmarshal(d1After["minted_at"], &minted1); err != nil || !minted1.Equal(claimAt1) {
			t.Fatalf("detail minted_at = %s (%v), want %v", d1After["minted_at"], err, claimAt1)
		}

		// Record 2: pickup record approved with validity_cap_seconds=15.
		r2 := f.submitAndAssist(t, 2, true)
		// Invalid caps are refused with 400 and leave the row pending.
		if w := f.voteWithCap(t, r2.RecordHandle, "approve", 45); w.Code != 400 {
			t.Fatalf("non-preset cap = %d %s, want 400", w.Code, w.Body)
		}
		if w := f.voteWithCap(t, r2.RecordHandle, "deny", 15); w.Code != 400 {
			t.Fatalf("capped deny = %d %s, want 400", w.Code, w.Body)
		}
		if readApproval(t, f.db, 2).Record.Header.Decision != nil {
			t.Fatal("invalid cap vote decided record")
		}
		// Valid cap 15 reaches the decision and the minted signature.
		if w := f.voteWithCap(t, r2.RecordHandle, "approve", 15); w.Code != 200 {
			t.Fatalf("approve capped 2: %d %s", w.Code, w.Body)
		}
		rec2 = readApproval(t, f.db, 2).Record
		if rec2.Header.Decision == nil || rec2.Header.Decision.ValidityCapSeconds != 15 {
			t.Fatalf("decision cap = %+v, want 15", rec2.Header.Decision)
		}
		d2 := f.getDetail(t, r2.RecordHandle)
		if string(d2["validity_cap_seconds"]) != "15" {
			t.Fatalf("detail validity_cap_seconds = %s, want 15", d2["validity_cap_seconds"])
		}
		f.flushRecord(t, 2)
		f.clock.Advance(25 * time.Second)
		claimAt2 = f.clock.Wall().Truncate(time.Second)
		resp2 := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 2))
		if resp2.Claim == nil || resp2.Claim.Status != ap.ClaimSignatures || resp2.Claim.ValidityCapSeconds != 15 {
			t.Fatalf("claim 2: %+v", resp2.Claim)
		}
		if resp2.Claim.SignedAt == nil || !resp2.Claim.SignedAt.Equal(claimAt2) {
			t.Fatalf("claim 2 signed_at = %v, want %v", resp2.Claim.SignedAt, claimAt2)
		}
		_, payload2, err := sigwire.DecodeSigned(resp2.Claim.Signatures[0])
		if err != nil {
			t.Fatalf("decode sig 2: %v", err)
		}
		if payload2.Exp-payload2.TS != 15 {
			t.Logf("capped sig ts=%d ttl=%d, want ts=%d ttl=15", payload2.TS, payload2.Exp-payload2.TS, claimAt2.Unix())
			t.Fatal("MUTATION-EFFECT hosted-minter-ignores-cap")
		}
		if payload2.TS != claimAt2.Unix() {
			t.Fatalf("capped sig ts=%d, want %d", payload2.TS, claimAt2.Unix())
		}
		step2 := rec2.Payload.Plan.CommandJob.Steps[0]
		if _, err := gate.VerifyKeyset(resp2.Claim.Signatures[0], keys, claimAt2.Add(10*time.Second), []string{step2.Target.TrustedHostFingerprint}, step2.Target.ResolvedUser); err != nil {
			t.Fatalf("gate verify capped within 15s: %v", err)
		}
		if _, err := gate.VerifyKeyset(resp2.Claim.Signatures[0], keys, claimAt2.Add(15*time.Second), []string{step2.Target.TrustedHostFingerprint}, step2.Target.ResolvedUser); err == nil {
			t.Fatal("gate accepted capped signature at exp")
		}

		// Record 3: legacy record omits all four v0.4 detail fields and refuses a cap.
		r3 := f.submitAndAssist(t, 3, false)
		d3 := f.getDetail(t, r3.RecordHandle)
		for _, absent := range []string{"pickup_seconds", "validity_cap_seconds", "minted_at", "revoked_at"} {
			if _, ok := d3[absent]; ok {
				t.Fatalf("legacy detail included v0.4 field %q: %s", absent, d3[absent])
			}
		}
		if w := f.voteWithCap(t, r3.RecordHandle, "approve", 15); w.Code != 400 {
			t.Fatalf("cap on legacy v2 record = %d %s, want 400", w.Code, w.Body)
		}
	})

	// ApprovalV2Minter fail-closed validation on MintSpec.
	if rec2.Payload == nil {
		// Allow running minter_* subtests directly without pickup_claim_and_cap_15.
		r2 := f.submitAndAssist(t, 2, true)
		if w := f.voteWithCap(t, r2.RecordHandle, "approve", 15); w.Code != 200 {
			t.Fatalf("approve capped 2: %d %s", w.Code, w.Body)
		}
		rec2 = readApproval(t, f.db, 2).Record
		claimAt2 = f.clock.Wall().Truncate(time.Second)
	}
	plan2 := rec2.Payload.Plan
	minter := ApprovalV2Minter{Core: f.core}
	for _, bad := range []struct {
		name string
		spec ap.MintSpec
	}{
		{"zero_at", ap.MintSpec{TTLs: []int{15}}},
		{"missing_ttl", ap.MintSpec{At: claimAt2}},
		{"extra_ttl", ap.MintSpec{At: claimAt2, TTLs: []int{15, 15}}},
		{"zero_ttl", ap.MintSpec{At: claimAt2, TTLs: []int{0}}},
		{"widened_ttl", ap.MintSpec{At: claimAt2, TTLs: []int{120}}},
	} {
		t.Run("minter_"+bad.name, func(t *testing.T) {
			if _, err := minter.Mint(context.Background(), plan2, bad.spec); err == nil {
				t.Fatalf("ApprovalV2Minter accepted %s", bad.name)
			}
		})
	}
}

// TestHostedPickupStalePreMintRemintOnceAndTwiceBusy verifies both hosted
// pre-mint staleness paths:
//   - stale once: transact passes MintStale through, claimOnce discards and
//     re-mints once, and exactly one set leaves;
//   - stale twice: HTTP Claim returns the byte-exact response-busy.json golden
//     envelope with Retry-After: 1 and leaves the row unchanged.
func TestHostedPickupStalePreMintRemintOnceAndTwiceBusy(t *testing.T) {
	t.Parallel()
	sig1 := "SSHGATE_SIG:" + strings.Repeat("Ab-_", 21) + "Q0:eyJjbWQiOiJzdGFsZSJ9"
	sig2 := "SSHGATE_SIG:" + strings.Repeat("Cd-_", 21) + "Q0:eyJjbWQiOiJmcmVzaCJ9"

	t.Run("once_remints_single_set", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		f.flushRecord(t, 1)

		var calls atomic.Int32
		var secondAt time.Time
		f.e.config.Minter = approvalMintFunc(func(_ context.Context, _ ap.ApprovalPlanV1, spec ap.MintSpec) ([]string, error) {
			if calls.Add(1) == 1 {
				// Exceed MaxPreMintLag (5s) so the first transact answers MintStale.
				f.clock.Advance(6 * time.Second)
				return []string{sig1}, nil
			}
			secondAt = spec.At
			return []string{sig2}, nil
		})

		row := readApproval(t, f.db, 1)
		cl := ap.Claim{Token: statetest.Token(statetest.ID(1)), PlanHash: row.Record.Header.PlanHash}
		// Call claimOnce directly so Claim()'s flush-wait loop cannot mask a
		// broken transact that collapses MintStale into ClaimNotReady.
		ans, err := f.e.claimOnce(context.Background(), approvalKey(1), cl)
		if err != nil {
			t.Fatalf("claimOnce: %v", err)
		}
		if ans.Claim != ap.ClaimSignatures {
			t.Logf("claimOnce status = %q, want signatures (transact masked MintStale?)", ans.Claim)
			t.Fatal("MUTATION-EFFECT hosted-transact-masks-stale-spec")
		}
		if calls.Load() != 2 {
			t.Fatalf("mint calls = %d, want 2", calls.Load())
		}
		if len(ans.Signatures) != 1 || ans.Signatures[0] != sig2 {
			t.Fatalf("signatures = %v, want [%s]", ans.Signatures, sig2)
		}
		if !ans.SignedAt.Equal(secondAt) {
			t.Fatalf("signed_at = %v, want %v", ans.SignedAt, secondAt)
		}
		stored := readApproval(t, f.db, 1).Record
		if stored.Header.ClaimCount != 1 || len(stored.Payload.Signatures) != 1 || stored.Payload.Signatures[0] != sig2 {
			t.Fatalf("stored after re-mint: count=%d sigs=%v", stored.Header.ClaimCount, stored.Payload.Signatures)
		}

		// Also verify end-to-end through HTTP POST /v2/approvals/{id}/claim.
		r2 := f.submitAndAssist(t, 2, true)
		if w := f.voteWithCap(t, r2.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve 2: %d %s", w.Code, w.Body)
		}
		f.flushRecord(t, 2)
		calls.Store(0)
		resp := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 2))
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || calls.Load() != 2 || len(resp.Claim.Signatures) != 1 || resp.Claim.Signatures[0] != sig2 {
			t.Fatalf("HTTP re-mint claim = %+v calls=%d", resp.Claim, calls.Load())
		}
		if resp.Claim.SignedAt == nil || !resp.Claim.SignedAt.Equal(secondAt) {
			t.Fatalf("HTTP signed_at = %v, want %v", resp.Claim.SignedAt, secondAt)
		}
	})

	t.Run("twice_busy_golden_and_unchanged", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		f.flushRecord(t, 1)
		before := readApproval(t, f.db, 1).RecordJSON

		var calls atomic.Int32
		f.e.config.Minter = approvalMintFunc(func(_ context.Context, _ ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
			calls.Add(1)
			f.clock.Advance(6 * time.Second)
			return []string{sig1}, nil
		})

		golden, err := os.ReadFile("../../../src/approvalwire/testdata/hosted/response-busy.json")
		if err != nil {
			t.Fatal(err)
		}
		w := f.claimHTTP(t, 1)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("twice stale HTTP status = %d %s, want 503", w.Code, w.Body)
		}
		if w.Header().Get("Retry-After") != "1" {
			t.Fatalf("Retry-After = %q, want 1", w.Header().Get("Retry-After"))
		}
		if !bytes.Equal(w.Body.Bytes(), golden) {
			t.Fatalf("busy body mismatch:\n got: %s\nwant: %s", w.Body.String(), string(golden))
		}
		if calls.Load() != 2 {
			t.Fatalf("mint calls = %d, want 2", calls.Load())
		}
		after := readApproval(t, f.db, 1)
		if !bytes.Equal(before, after.RecordJSON) || after.Record.Header.Mint != nil || after.Record.Header.ClaimCount != 0 {
			t.Fatalf("twice stale modified row: mint=%+v count=%d", after.Record.Header.Mint, after.Record.Header.ClaimCount)
		}
	})
}

// TestHostedRevokeAuthorizationOriginAndEffects verifies hosted revoke's
// in-transaction fail-closed role check (including deleted user and SQL lookup
// error), Origin guard, 409 on pending/non-live, unclaimed nothing_signed +
// machine Claim revoked + audit operator, and claimed signer_copy_erased.
func TestHostedRevokeAuthorizationOriginAndEffects(t *testing.T) {
	t.Parallel()

	t.Run("deleted_user_403", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		before := readApproval(t, f.db, 1).RecordJSON

		// Delete both the operator and admin rows after login; sessions stay in memory.
		for _, uid := range []string{"operator", "root"} {
			tx, err := f.db.BeginV2(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`DELETE FROM users WHERE id = ?`, uid); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			w := f.revokeHTTP(t, uid, r1.RecordHandle, map[string]any{})
			if w.Code != http.StatusForbidden {
				t.Logf("deleted %s revoke = %d %s, want 403", uid, w.Code, w.Body)
				t.Fatal("MUTATION-EFFECT hosted-revoke-skips-role-check")
			}
		}
		if !bytes.Equal(before, readApproval(t, f.db, 1).RecordJSON) {
			t.Fatal("deleted user revoke modified row")
		}
	})

	t.Run("lookup_error_fails_closed_403", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		before := readApproval(t, f.db, 1).RecordJSON

		// Force a non-ErrNoRows, non-BUSY SQL error on SELECT role FROM users.
		tx, err := f.db.BeginV2(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if _, err := tx.Exec(`DROP TABLE users`); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		w := f.revokeHTTP(t, "operator", r1.RecordHandle, map[string]any{})
		if w.Code != http.StatusForbidden {
			t.Logf("lookup error revoke = %d %s, want 403", w.Code, w.Body)
			t.Fatal("MUTATION-EFFECT hosted-revoke-lookup-error-allowed")
		}
		if !bytes.Equal(before, readApproval(t, f.db, 1).RecordJSON) {
			t.Fatal("lookup error revoke modified row")
		}
	})

	t.Run("bad_origin_refused", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		before := readApproval(t, f.db, 1).RecordJSON

		for _, origin := range []string{"", "https://evil.example"} {
			r := httptest.NewRequest("POST", "/ui/v2/request/"+r1.RecordHandle+"/revoke", bytes.NewReader([]byte(`{}`)))
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: f.s.Human.Auth.store.(*voteSessionStore).session.ID})
			w := httptest.NewRecorder()
			f.s.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("forbidden origin")) {
				t.Fatalf("origin %q: %d %s, want 403 forbidden origin", origin, w.Code, w.Body)
			}
		}
		if !bytes.Equal(before, readApproval(t, f.db, 1).RecordJSON) {
			t.Fatal("bad origin revoke modified row")
		}
	})

	t.Run("pending_record_409", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		before := readApproval(t, f.db, 1).RecordJSON
		w := f.revokeHTTP(t, "operator", r1.RecordHandle, map[string]any{})
		if w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte(`"not_live"`)) {
			t.Fatalf("pending revoke = %d %s, want 409 not_live", w.Code, w.Body)
		}
		if !bytes.Equal(before, readApproval(t, f.db, 1).RecordJSON) {
			t.Fatal("pending revoke modified row")
		}
	})

	t.Run("approved_unclaimed_nothing_signed_claim_revoked_and_audit", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		var audited []signerkit.AuditCall
		f.e.config.AuditSink = approvalSinkFunc(func(_ context.Context, c signerkit.AuditCall) error {
			audited = append(audited, c)
			return nil
		})
		var mintCalls atomic.Int32
		f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
			mintCalls.Add(1)
			return []string{approvalHTTPSignature}, nil
		})

		// Test both operator and admin roles can revoke.
		for i, revoker := range []string{"operator", "root"} {
			id := i + 1
			row := f.submitAndAssist(t, id, true)
			if w := f.voteWithCap(t, row.RecordHandle, "approve", 0); w.Code != 200 {
				t.Fatalf("approve %d: %d %s", id, w.Code, w.Body)
			}
			f.flushRecord(t, id)

			w := f.revokeHTTP(t, revoker, row.RecordHandle, map[string]any{})
			if w.Code != http.StatusOK {
				t.Fatalf("revoke %d by %s: %d %s", id, revoker, w.Code, w.Body)
			}
			var listed []uiV2AuditEntry
			if err := json.Unmarshal(listJSON(t, f.s, "/ui/audit")["v2_entries"], &listed); err != nil || len(listed) != id {
				t.Fatalf("audit page: %d rows, %v", len(listed), err)
			}
			for _, entry := range listed {
				if entry.RevokedAt == nil {
					t.Fatalf("the audit page does not say that %s was revoked", entry.RecordHandle)
				}
			}
			var resp revokeV2Response
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.RecordHandle != row.RecordHandle || !resp.Revoked || resp.Effect != "nothing_signed" || resp.SignedAt != nil || resp.ExpiresAt != nil {
				t.Fatalf("revoke %d resp = %+v", id, resp)
			}

			// Detail JSON exposes revoked_at.
			detail := f.getDetail(t, row.RecordHandle)
			if _, ok := detail["revoked_at"]; !ok {
				t.Fatalf("detail %d missing revoked_at", id)
			}

			// Machine Claim answers materialization_error{revoked} without calling Minter.
			claimResp := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, id))
			if claimResp.Claim == nil || claimResp.Claim.Status != ap.ClaimMaterializationError || claimResp.Claim.Reason != ap.MintReasonRevoked {
				t.Fatalf("claim %d after revoke = %+v", id, claimResp.Claim)
			}
			if mintCalls.Load() != 0 {
				t.Fatalf("minter called %d times after unclaimed revoke", mintCalls.Load())
			}

			// Repeat revoke answers 409 not_live.
			if w2 := f.revokeHTTP(t, revoker, row.RecordHandle, map[string]any{}); w2.Code != http.StatusConflict {
				t.Fatalf("repeat revoke %d = %d %s, want 409", id, w2.Code, w2.Body)
			}
		}

		// Flush audit outbox and confirm revoked events carry operator:<id>.
		if f.e.flushPass(context.Background()) {
			t.Fatal("flushPass failed")
		}
		foundOp, foundAdmin := false, false
		for _, c := range audited {
			if c.Approval != nil && c.Approval.Transition == "revoked{operator:operator}" && c.Lifecycle == "approval-revoked{operator:operator}" {
				foundOp = true
			}
			if c.Approval != nil && c.Approval.Transition == "revoked{operator:root}" && c.Lifecycle == "approval-revoked{operator:root}" {
				foundAdmin = true
			}
		}
		if !foundOp || !foundAdmin {
			t.Fatalf("missing revoked operator audit lines (op=%v admin=%v): %+v", foundOp, foundAdmin, audited)
		}
	})

	t.Run("approved_claimed_signer_copy_erased", func(t *testing.T) {
		f := newSLCHostedFixture(t, false)
		r1 := f.submitAndAssist(t, 1, true)
		if w := f.voteWithCap(t, r1.RecordHandle, "approve", 15); w.Code != 200 {
			t.Fatalf("approve: %d %s", w.Code, w.Body)
		}
		f.flushRecord(t, 1)
		f.clock.Advance(10 * time.Second)
		claimAt := f.clock.Wall().Truncate(time.Second)
		claimResp := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 1))
		if claimResp.Claim == nil || claimResp.Claim.Status != ap.ClaimSignatures {
			t.Fatalf("claim: %+v", claimResp.Claim)
		}

		w := f.revokeHTTP(t, "root", r1.RecordHandle, map[string]any{})
		if w.Code != http.StatusOK {
			t.Fatalf("revoke claimed: %d %s", w.Code, w.Body)
		}
		var resp revokeV2Response
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Revoked || resp.Effect != "signer_copy_erased" {
			t.Fatalf("revoke claimed resp = %+v", resp)
		}
		if resp.SignedAt == nil || !resp.SignedAt.Equal(claimAt) {
			t.Fatalf("signed_at = %v, want %v", resp.SignedAt, claimAt)
		}
		if resp.ExpiresAt == nil || !resp.ExpiresAt.Equal(claimAt.Add(15*time.Second)) {
			t.Fatalf("expires_at = %v, want %v", resp.ExpiresAt, claimAt.Add(15*time.Second))
		}
		stored := readApproval(t, f.db, 1)
		if stored.Class != ap.ClassAwaitingReport || len(stored.Record.Payload.Signatures) != 0 || stored.Record.Header.RevokedAt == nil {
			t.Fatalf("stored after claimed revoke: class=%s sigs=%d revoked=%v", stored.Class, len(stored.Record.Payload.Signatures), stored.Record.Header.RevokedAt)
		}
		repeat := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 1))
		if repeat.Claim == nil || repeat.Claim.Status != ap.ClaimExpired {
			t.Fatalf("repeat claim after erase = %+v, want expired", repeat.Claim)
		}
	})
}

// TestHostedRevokeStepUpAndGrace verifies C3: under --require-step-up, Revoke
// requires a step-up code (401 without one), opens the 5-minute cancel grace on
// a valid code so a second revoke inside the grace needs no code, and runs
// no-op checks (pending, already-revoked, unknown handle) before step-up so
// they spend no code.
func TestHostedRevokeStepUpAndGrace(t *testing.T) {
	t.Parallel()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "revoke-stepup.db"), lockoutStart())
	h.admin()
	rootSession := h.session("root")

	approvePickup := func() *sqlitestore.V2Row {
		t.Helper()
		h.v2++
		id := h.v2
		d := pickupApprovalDraft(id)
		d.SubmitNotAfter = h.clock.Wall().Add(ap.ValidityMin)
		if _, err := h.e.Submit(context.Background(), "client", "", d); err != nil {
			t.Fatal(err)
		}
		if _, _, err := h.e.mutate(context.Background(), approvalKey(id), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
			t.Fatal(err)
		}
		row := readApproval(t, h.db, id)
		if _, err := h.e.Vote(context.Background(), approvalKey(id), ap.CastVote{
			Operator: "operator", Decision: ap.VoteApprove, Authn: "webauthn",
			Hosted: &ap.HostedTap{PlanHash: row.Record.Header.PlanHash, Revision: 1, Digest: row.Record.Header.Assist.Digest, Actions: ap.ActionsAt(1)},
		}); err != nil {
			t.Fatal(err)
		}
		return readApproval(t, h.db, id)
	}

	r1 := approvePickup()
	r2 := approvePickup()
	r3 := approvePickup()
	nPending := h.submitV2()
	rPending := readApproval(t, h.db, nPending)

	revoke := func(handle, code string) *httptest.ResponseRecorder {
		body := map[string]string{}
		if code != "" {
			body["step_up_totp"] = code
		}
		return h.do("POST", "/ui/v2/request/"+handle+"/revoke", rootSession, body)
	}

	// 1. No code on live record -> 401 and row unchanged.
	beforeR1 := r1.RecordJSON
	if w := revoke(r1.RecordHandle, ""); w.Code == http.StatusOK {
		t.Logf("revoke without code succeeded: %d %s", w.Code, w.Body)
		t.Fatal("MUTATION-EFFECT hosted-revoke-skips-stepup")
	} else if w.Code != http.StatusUnauthorized || w.Body.String() != stepUpBody {
		t.Fatalf("revoke without code = %d %s, want 401 step-up required", w.Code, w.Body)
	}
	if !bytes.Equal(beforeR1, readApproval(t, h.db, 1).RecordJSON) {
		t.Fatal("code-less revoke modified record")
	}

	// 2. Pending (not live) record with a valid code -> 409 not_live, spends NO code.
	stepBefore := h.lastStep()
	if w := revoke(rPending.RecordHandle, h.code()); w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte(`"not_live"`)) {
		t.Fatalf("pending revoke with code = %d %s, want 409 not_live", w.Code, w.Body)
	}
	if h.lastStep() != stepBefore {
		t.Fatalf("pending revoke spent TOTP code: lastStep %s -> %s", stepBefore, h.lastStep())
	}

	// 3. Unknown handle with a valid code -> 404, spends NO code.
	if w := revoke("0000000000000000", h.code()); w.Code != http.StatusNotFound {
		t.Fatalf("unknown handle revoke = %d %s, want 404", w.Code, w.Body)
	}
	if h.lastStep() != stepBefore {
		t.Fatalf("unknown handle revoke spent TOTP code: lastStep %s -> %s", stepBefore, h.lastStep())
	}

	// 4. Valid code on r1 -> 200 nothing_signed, spends code, opens 5-minute grace.
	if w := revoke(r1.RecordHandle, h.code()); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"nothing_signed"`)) {
		t.Fatalf("valid code revoke r1 = %d %s, want 200", w.Code, w.Body)
	}
	if h.lastStep() == stepBefore {
		t.Fatal("valid code revoke did not record TOTP step")
	}

	// 5. Second revoke (r2) inside grace needs NO code.
	h.now = h.now.Add(cancelGraceFor - time.Second)
	if w := revoke(r2.RecordHandle, ""); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"nothing_signed"`)) {
		t.Fatalf("second revoke inside grace = %d %s, want 200", w.Code, w.Body)
	}

	// 6. After grace ends, r3 without a code returns 401.
	h.now = h.now.Add(2 * time.Second)
	if w := revoke(r3.RecordHandle, ""); w.Code != http.StatusUnauthorized || w.Body.String() != stepUpBody {
		t.Fatalf("revoke after grace expired = %d %s, want 401", w.Code, w.Body)
	}

	// 7. Already-revoked r1 with a fresh valid code spends NO code.
	h.now = h.now.Add(30 * time.Second)
	stepAfterGrace := h.lastStep()
	if w := revoke(r1.RecordHandle, h.code()); w.Code != http.StatusConflict || !bytes.Contains(w.Body.Bytes(), []byte(`"not_live"`)) {
		t.Fatalf("already-revoked r1 = %d %s, want 409 not_live", w.Code, w.Body)
	}
	if h.lastStep() != stepAfterGrace {
		t.Fatalf("already-revoked r1 spent TOTP code: %s -> %s", stepAfterGrace, h.lastStep())
	}
}

// TestHostedRevokeBusyContentionFileBacked verifies that a held BEGIN IMMEDIATE
// on a file-backed SQLite DB returns 503 and leaves the row unchanged, and that
// retrying once the writer releases succeeds.
func TestHostedRevokeBusyContentionFileBacked(t *testing.T) {
	t.Parallel()
	f := newSLCHostedFixture(t, true)
	r1 := f.submitAndAssist(t, 1, true)
	if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	before := readApproval(t, f.db, 1).RecordJSON

	tx, err := f.db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	released := make(chan struct{})
	go func() {
		timer := time.NewTimer(6 * time.Second)
		defer timer.Stop()
		<-timer.C
		_ = tx.Rollback()
		close(released)
	}()

	w := f.revokeHTTP(t, "root", r1.RecordHandle, map[string]any{})
	if w.Code != http.StatusServiceUnavailable || !bytes.Contains(w.Body.Bytes(), []byte("busy — retry")) {
		t.Fatalf("held BEGIN IMMEDIATE revoke = %d %s, want 503 busy", w.Code, w.Body)
	}
	if !bytes.Equal(before, readApproval(t, f.db, 1).RecordJSON) {
		t.Fatal("busy revoke changed row")
	}
	<-released
	if w := f.revokeHTTP(t, "root", r1.RecordHandle, map[string]any{}); w.Code != http.StatusOK {
		t.Fatalf("revoke after release = %d %s, want 200", w.Code, w.Body)
	}
}

// TestHostedUILiveListsOnlyApprovedLiveAndAppliesClock verifies GET /ui/live
// returns only approved live rows, runs pure Clock in memory without committing,
// and enforces session + role checks.
func TestHostedUILiveListsOnlyApprovedLiveAndAppliesClock(t *testing.T) {
	t.Parallel()
	f := newSLCHostedFixture(t, false)

	// 1: pending (must not appear).
	f.submitAndAssist(t, 1, true)

	// 2: denied (must not appear).
	r2 := f.submitAndAssist(t, 2, true)
	if w := f.voteWithCap(t, r2.RecordHandle, "deny", 0); w.Code != 200 {
		t.Fatalf("deny 2: %d %s", w.Code, w.Body)
	}

	// 3: approved pickup at T0 (pickup_end = T0+60s); will expire once clock
	// reaches T0+65s without reconcile running.
	r3 := f.submitAndAssist(t, 3, true)
	if w := f.voteWithCap(t, r3.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve 3: %d %s", w.Code, w.Body)
	}

	// Advance to T0+50s (record 3 is still live, so subsequent submits cannot
	// reconcile it out of class='live').
	f.clock.Advance(50 * time.Second)

	// 4: approved pickup at T0+50s, unclaimed -> awaiting_pickup (expires T0+110s).
	r4 := f.submitAndAssist(t, 4, true)
	if w := f.voteWithCap(t, r4.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve 4: %d %s", w.Code, w.Body)
	}

	// 5: approved pickup at T0+50s, capped 30s, claimed at T0+50s -> signed (expires T0+80s, gate_skew_note: true).
	r5 := f.submitAndAssist(t, 5, true)
	if w := f.voteWithCap(t, r5.RecordHandle, "approve", 30); w.Code != 200 {
		t.Fatalf("approve 5: %d %s", w.Code, w.Body)
	}
	f.flushRecord(t, 5)
	if resp := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 5)); resp.Claim.Status != ap.ClaimSignatures {
		t.Fatalf("claim 5: %+v", resp.Claim)
	}

	// 7: approved then revoked (must not appear).
	r7 := f.submitAndAssist(t, 7, true)
	if w := f.voteWithCap(t, r7.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve 7: %d %s", w.Code, w.Body)
	}
	if w := f.revokeHTTP(t, "root", r7.RecordHandle, map[string]any{}); w.Code != 200 {
		t.Fatalf("revoke 7: %d %s", w.Code, w.Body)
	}

	// 8: approved, claimed, final-reported (must not appear).
	r8 := f.submitAndAssist(t, 8, true)
	if w := f.voteWithCap(t, r8.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve 8: %d %s", w.Code, w.Body)
	}
	f.flushRecord(t, 8)
	cl8 := ap.Claim{Token: statetest.Token(statetest.ID(8)), PlanHash: readApproval(t, f.db, 8).Record.Header.PlanHash}
	if _, err := f.e.Claim(context.Background(), approvalKey(8), cl8); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Report(context.Background(), approvalKey(8), approvalReport(cl8)); err != nil {
		t.Fatal(err)
	}

	// 6: approved legacy at T0+55s, unclaimed -> awaiting_claim (expires T0+115s).
	f.clock.Advance(5 * time.Second)
	r6 := f.submitAndAssist(t, 6, false)
	if w := f.voteWithCap(t, r6.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve 6: %d %s", w.Code, w.Body)
	}

	// Now advance to T0+65s with NO submits or reconcile: record 3 is past its
	// 60s pickup_end while still class='live' in SQLite.
	f.clock.Advance(10 * time.Second)
	beforeExpired := readApproval(t, f.db, 3)
	if beforeExpired.Class != ap.ClassLive {
		t.Fatalf("record 3 class before /ui/live = %s, want live (unreconciled)", beforeExpired.Class)
	}

	alignVoteSession(f.s, context.Background(), f.clock.Wall())
	out := listJSON(t, f.s, "/ui/live")
	var items []ap.Live
	if err := json.Unmarshal(out["live"], &items); err != nil {
		t.Fatalf("decode /ui/live: %v (%s)", err, out["live"])
	}
	// Expect order by shortest time left: r5 (signed, 15s left), r4 (awaiting_pickup, 45s left), r6 (awaiting_claim, 50s left).
	if len(items) != 3 {
		t.Fatalf("/ui/live len = %d, want 3: %+v", len(items), items)
	}
	if items[0].RecordHandle != r5.RecordHandle || items[0].State != ap.LiveSigned || !items[0].GateSkewNote || items[0].ValidityCapSeconds != 30 || items[0].TimeLeftSeconds != 15 {
		t.Fatalf("live[0] = %+v", items[0])
	}
	if items[1].RecordHandle != r4.RecordHandle || items[1].State != ap.LiveAwaitingPickup || items[1].GateSkewNote || items[1].TimeLeftSeconds != 45 {
		t.Fatalf("live[1] = %+v", items[1])
	}
	if items[2].RecordHandle != r6.RecordHandle || items[2].State != ap.LiveAwaitingClaim || items[2].GateSkewNote || items[2].TimeLeftSeconds != 50 {
		t.Fatalf("live[2] = %+v", items[2])
	}
	// Record 3 was dropped by pure Clock in memory without writing to SQLite.
	afterExpired := readApproval(t, f.db, 3)
	if !bytes.Equal(beforeExpired.RecordJSON, afterExpired.RecordJSON) || afterExpired.Class != ap.ClassLive {
		t.Fatal("/ui/live mutated expired row in SQLite")
	}

	// Unauthenticated request gets 401.
	unauth := httptest.NewRecorder()
	f.s.ServeHTTP(unauth, httptest.NewRequest("GET", "/ui/live", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /ui/live = %d, want 401", unauth.Code)
	}
}

// TestHostedFutureDatedChecksMintedAt verifies hostedFutureDated and
// reconcileStartup count claimed pickup records with minted_at > now + ReleaseSkew.
func TestHostedFutureDatedChecksMintedAt(t *testing.T) {
	t.Parallel()
	f := newSLCHostedFixture(t, false)
	f.e.config.Logger = log.New(io.Discard, "", 0)

	r1 := f.submitAndAssist(t, 1, true)
	if w := f.voteWithCap(t, r1.RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	f.flushRecord(t, 1)
	f.clock.Advance(20 * time.Second)
	if resp := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 1)); resp.Claim.Status != ap.ClaimSignatures {
		t.Fatalf("claim: %+v", resp.Claim)
	}
	rec := readApproval(t, f.db, 1).Record
	mintedAt := *rec.Header.Mint.At

	// At minted_at - 5s: within ReleaseSkew (5s), not future-dated.
	if hostedFutureDated(rec, ap.Now{Wall: mintedAt.Add(-ap.ReleaseSkew)}, f.e.config.Settings) {
		t.Fatal("minted_at at exact ReleaseSkew flagged as future-dated")
	}
	// At minted_at - 6s (decided_at is 20s before minted_at, so decided_at is in the past!):
	// minted_at is 6s ahead -> MUST be flagged as future-dated!
	if !hostedFutureDated(rec, ap.Now{Wall: mintedAt.Add(-ap.ReleaseSkew - time.Second)}, f.e.config.Settings) {
		t.Fatal("future minted_at (> ReleaseSkew) not flagged by hostedFutureDated")
	}

	// Step wall backward 6s and run reconcileStartup -> FutureDatedAtStartup == 1.
	f.clock.StepWall(-6 * time.Second)
	if err := f.e.reconcileStartup(context.Background()); err != nil {
		t.Fatalf("reconcileStartup: %v", err)
	}
	m, err := f.e.Metrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.FutureDatedAtStartup != 1 {
		t.Fatalf("FutureDatedAtStartup = %d, want 1", m.FutureDatedAtStartup)
	}
}
