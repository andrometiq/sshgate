package sqlitestore

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestMigration11LiveIndexAndListLiveV2(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "m11.db")
	db := lockoutDB(t, path, "op1")

	var migName string
	if err := db.db.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE version = 11`).Scan(&migName); err != nil || migName != "approvals_v2_live_index" {
		t.Fatalf("schema_migrations v11 = (%q, %v); want approvals_v2_live_index", migName, err)
	}

	settings := ap.Settings{Hosted: true, Retention: 7 * 24 * time.Hour, ReportHorizon: ap.ReportHorizonDefault}
	epoch := statetest.Epoch(1)
	now := ap.Now{Wall: statetest.T0, Elapsed: time.Second}

	seedRecord := func(id int, mode string, ttlSec int) V2Key {
		t.Helper()
		draft := statetest.JobDraft(statetest.ID(id), ap.CoordinatorExecutor, statetest.T0, statetest.Write("systemctl restart app", ttlSec))
		draft.MintAtPickup = true
		cmd := statetest.SubmitOf(draft, statetest.PrincipalA, statetest.T0, ap.ValidityMin)
		rec, ans := ap.Apply(nil, cmd, now, ap.Inputs{Epoch: epoch, Settings: settings})
		if ans.Code != "" {
			t.Fatalf("submit %d: %+v", id, ans)
		}
		if mode != "pending" {
			rec, ans = ap.Apply(&rec, ap.AssistDone{Unavailable: "test"}, now, ap.Inputs{Epoch: epoch, Settings: settings})
			if ans.Code != "" {
				t.Fatalf("assist %d: %+v", id, ans)
			}
		}
		vote := func(dec string, at time.Time, capSec int) {
			n := ap.Now{Wall: at, Elapsed: time.Second + at.Sub(statetest.T0)}
			rec, ans = ap.Apply(&rec, ap.CastVote{
				Operator: "op1", Decision: dec, Authn: "session", ValidityCap: capSec,
				Flags:  ap.VoteFlags{DenyVeto: true},
				Hosted: &ap.HostedTap{PlanHash: rec.Header.PlanHash, Revision: 1, Digest: rec.Header.Assist.Digest, Actions: ap.ActionsAt(1)},
			}, n, ap.Inputs{Epoch: epoch, Settings: settings})
			if ans.Code != "" || ans.Noise {
				t.Fatalf("vote %d: %+v", id, ans)
			}
		}
		putAt := now
		switch mode {
		case "pending":
		case "denied":
			vote(ap.VoteDeny, statetest.T0.Add(time.Second), 0)
			if rec.Header.Decision == nil || rec.Header.Decision.Status != ap.ApprovalDenied {
				t.Fatalf("denied %d: decision=%+v", id, rec.Header.Decision)
			}
		case "approved-live-later":
			vote(ap.VoteApprove, statetest.T0.Add(20*time.Second), 0)
			putAt = ap.Now{Wall: statetest.T0.Add(20 * time.Second), Elapsed: 21 * time.Second}
		case "approved-live-earlier":
			vote(ap.VoteApprove, statetest.T0.Add(5*time.Second), 0)
			putAt = ap.Now{Wall: statetest.T0.Add(5 * time.Second), Elapsed: 6 * time.Second}
		case "approved-revoked-settled":
			vote(ap.VoteApprove, statetest.T0.Add(2*time.Second), 0)
			rec, ans = ap.Apply(&rec, ap.Revoke{By: "op1"}, ap.Now{Wall: statetest.T0.Add(3 * time.Second), Elapsed: 4 * time.Second}, ap.Inputs{Epoch: epoch, Settings: settings})
			if ans.Code != "" || ans.Reason != "" {
				t.Fatalf("revoke %d: %+v", id, ans)
			}
		case "approved-claimed-revoked-awaiting":
			vote(ap.VoteApprove, statetest.T0.Add(2*time.Second), 15)
			rec, _ = ap.Apply(&rec, ap.Flush{Through: rec.Header.OutboxSeq}, ap.Now{Wall: statetest.T0.Add(3 * time.Second), Elapsed: 4 * time.Second}, ap.Inputs{Epoch: epoch, Settings: settings})
			claimAt := statetest.T0.Add(4 * time.Second)
			rec, ans = ap.Apply(&rec, ap.Claim{Token: statetest.Token(statetest.ID(id)), PlanHash: rec.Header.PlanHash},
				ap.Now{Wall: claimAt, Elapsed: 5 * time.Second},
				ap.Inputs{Epoch: epoch, Settings: settings, Minted: []string{"sig"}, MintSpec: &ap.MintSpec{At: claimAt, TTLs: []int{15}}})
			if ans.Claim != ap.ClaimSignatures {
				t.Fatalf("claim %d: %+v", id, ans)
			}
			rec, ans = ap.Apply(&rec, ap.Revoke{By: "op1"}, ap.Now{Wall: statetest.T0.Add(5 * time.Second), Elapsed: 6 * time.Second}, ap.Inputs{Epoch: epoch, Settings: settings})
			if ans.Code != "" || ans.Reason != "" {
				t.Fatalf("revoke claimed %d: %+v", id, ans)
			}
		default:
			t.Fatalf("unknown mode %s", mode)
		}
		key := V2Key{ClientID: rec.Header.Principal, SubPrincipal: rec.Header.SubPrincipal, RequestID: rec.Header.RequestID}
		tx, err := db.BeginV2(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutV2(ctx, tx, key, rec, V2Projection{Now: putAt, Epoch: epoch, Settings: settings}); err != nil {
			_ = tx.Rollback()
			t.Fatalf("PutV2 %d: %v", id, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return key
	}

	// Seed a mix of pending (decision_status IS NULL, class='live'), denied,
	// revoked (settled and awaiting_report), and two approved live rows.
	for i := 1; i <= 10; i++ {
		seedRecord(i, "pending", 60)
	}
	seedRecord(11, "denied", 60)
	seedRecord(12, "approved-revoked-settled", 60)
	seedRecord(13, "approved-claimed-revoked-awaiting", 60)
	kLater := seedRecord(14, "approved-live-later", 60)
	kEarlier := seedRecord(15, "approved-live-earlier", 60)

	// Verify EXPLAIN QUERY PLAN uses idx_approvals_v2_live with no temp B-tree.
	rows, err := db.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+selectV2+` WHERE decision_status='approved' AND class='live' ORDER BY last_window_end LIMIT ?`, 100)
	if err != nil {
		t.Fatalf("EXPLAIN ListLiveV2: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	joined := strings.Join(details, "\n")
	if !strings.Contains(joined, "idx_approvals_v2_live") {
		t.Fatalf("EXPLAIN ListLiveV2 did not use idx_approvals_v2_live:\n%s", joined)
	}
	if strings.Contains(joined, "USE TEMP B-TREE") {
		t.Fatalf("EXPLAIN ListLiveV2 required temp B-tree sort:\n%s", joined)
	}
	if strings.Contains(joined, "SCAN approvals_v2") && !strings.Contains(joined, "USING INDEX idx_approvals_v2_live") {
		t.Fatalf("EXPLAIN ListLiveV2 fell back to table scan:\n%s", joined)
	}

	// Verify ListLiveV2 returns ONLY approved live rows ordered by last_window_end.
	live, err := db.ListLiveV2(ctx, 100)
	if err != nil {
		t.Fatalf("ListLiveV2: %v", err)
	}
	if len(live) != 2 {
		t.Logf("ListLiveV2 returned %d rows, want 2 (only approved live): %+v", len(live), live)
		t.Fatal("MUTATION-EFFECT listlivev2-drops-approved-filter")
	}
	if live[0].Key != kEarlier || live[1].Key != kLater {
		t.Fatalf("ListLiveV2 order = [%+v, %+v], want [%+v, %+v]", live[0].Key, live[1].Key, kEarlier, kLater)
	}
	for _, r := range live {
		if r.Record.Header.Decision == nil || r.Record.Header.Decision.Status != ap.ApprovalApproved {
			t.Fatalf("ListLiveV2 returned non-approved row: %s", fmt.Sprintf("%+v", r.Key))
		}
	}

	// ClearTOTPLockout must remain compatible with schema v11.
	emptyBucket(t, db, "op1", store.TOTPClassSignIn, lockoutT0)
	cleared, err := db.ClearTOTPLockout(ctx, "op1")
	if err != nil || cleared != 1 {
		t.Fatalf("ClearTOTPLockout on schema v11 = (%d, %v); want (1, nil)", cleared, err)
	}
}
