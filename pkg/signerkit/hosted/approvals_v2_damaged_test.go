package hosted

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// copyApprovals adds n copies of the approval with the request ID from, under
// the IDs "copy-1" and up, and changes the columns of the copies by set.
func copyApprovals(t testing.TB, db *sqlitestore.DB, from string, n int, set string) {
	t.Helper()
	const columns = `record_json, decision_status, decided_at, mint_state, mint_error_reason, last_window_end, claim_count,
 final_class, audited_complete, shed, payload_bytes, submit_not_after, created_at, request_expires_at, view_status, class, next_due_at`
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO approvals_v2 (client_id, sub_principal, request_id, record_handle, `+columns+`)
		SELECT client_id, sub_principal, 'copy-' || i, 'handle-' || i, `+columns+` FROM approvals_v2, n WHERE request_id = ?`, n, from); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE approvals_v2 SET ` + set + ` WHERE request_id LIKE 'copy-%'`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// More damaged rows are due than one pass takes. The healthy row behind them
// still expires, and new requests still come in.
func TestDamagedRowsHoldUpNothing(t *testing.T) {
	t.Parallel()
	const damaged = ap.FlushBatch + 50
	for _, first := range []string{"worker", "submit"} {
		t.Run(first, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			e, db, clock := approvalEngineFixture(t, true)
			approvalWorkerSink(e)
			var logs bytes.Buffer
			e.config.Logger = log.New(&logs, "", 0)
			submitApproval(t, e, 1)
			copyApprovals(t, db, statetest.ID(1), damaged, `record_json='{}', decision_status='denied', decided_at=1, class='settled', next_due_at=1`)
			clock.Advance(25 * time.Hour)

			if first == "submit" {
				if _, err := e.Submit(ctx, "client", "", approvalDraftAt(2, clock.Wall())); err != nil {
					mutationEffect(t, "damaged-row-stops-submits", "submit: %v", err)
				}
			} else {
				// Two passes to meet them all, then a quiet one.
				requireApprovalCode(t, e.reconcile(ctx), ap.CodeRecordCorrupt)
				for range 2 {
					err := e.reconcile(ctx)
					if err != nil && e.damaged.len() < damaged {
						mutationEffect(t, "damaged-rows-starve-others", "%d of %d damaged rows met: %v", e.damaged.len(), damaged, err)
					}
				}
				if err := e.reconcile(ctx); err != nil {
					t.Errorf("damaged rows are reported again: %v", err)
				}
			}
			if d := readApproval(t, db, 1).Record.Header.Decision; d == nil || d.Status != ap.ApprovalExpired {
				mutationEffect(t, "damaged-rows-starve-others", "the healthy request did not expire: %+v", d)
			}
			if got := strings.Count(logs.String(), "damaged approval record skipped"); got != damaged {
				t.Errorf("%d rows logged; want each of %d once", got, damaged)
			}
			if m, err := e.Metrics(ctx); err != nil || m.Damaged != damaged || !strings.Contains(m.LogSummary(), fmt.Sprintf(" damaged=%d", damaged)) {
				t.Errorf("metrics count %d damaged rows, %v; want %d", m.Damaged, err, damaged)
			}

			// They stay, and each still takes its place under the limits.
			counts, err := e.approvalCounts(ctx)
			if err != nil || counts.All < damaged+1 {
				t.Fatalf("rows: %+v %v", counts, err)
			}
			e.config.MaxRows = counts.All
			if _, err := e.Submit(ctx, "client", "", approvalDraftAt(3, clock.Wall())); err == nil {
				mutationEffect(t, "damaged-rows-not-counted", "a request came in over the limit")
			} else {
				requireApprovalCode(t, err, ap.CodeQueueFull)
			}
		})
	}
}

// Nothing can be got from a damaged row, whether or not the worker has met it.
func TestDamagedRowStaysUnusable(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]string{
		"unreadable":             `UPDATE approvals_v2 SET record_json='{}', next_due_at=1 WHERE request_id='` + statetest.ID(1) + `'`,
		"record of another row":  `UPDATE approvals_v2 SET record_json=(SELECT record_json FROM approvals_v2 WHERE request_id='` + statetest.ID(2) + `'), next_due_at=1 WHERE request_id='` + statetest.ID(1) + `'`,
		"record of another name": `UPDATE approvals_v2 SET client_id='other', next_due_at=1 WHERE request_id='` + statetest.ID(1) + `'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			e, db, clock := approvalEngineFixture(t, true)
			approvalWorkerSink(e)
			claim := approvalReady(t, e, db)
			submitApproval(t, e, 2)
			plan := readApproval(t, db, 2).Record.Header.PlanHash
			e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
				t.Error("a damaged row was signed")
				return []string{"signature"}, nil
			})
			key := approvalKey(1)
			if name == "record of another name" {
				key.ClientID = "other"
			}
			execSQL(t, db, damage)
			stored := func() (raw []byte) {
				tx, err := db.BeginV2(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err := tx.QueryRow(`SELECT record_json FROM approvals_v2 WHERE client_id=? AND request_id=?`, key.ClientID, key.RequestID).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			before := stored()
			for _, met := range []bool{false, true} {
				if met {
					requireApprovalCode(t, e.reconcile(ctx), ap.CodeRecordCorrupt)
					if !e.damaged.has(key) {
						t.Fatal("the worker didn't note the row")
					}
				}
				_, err := e.Get(ctx, key)
				requireApprovalCode(t, err, ap.CodeRecordCorrupt)
				for _, hash := range []string{claim.PlanHash, plan} {
					_, err = e.Claim(ctx, key, ap.Claim{Token: claim.Token, PlanHash: hash})
					requireApprovalCode(t, err, ap.CodeRecordCorrupt)
					_, err = e.Vote(ctx, key, ap.CastVote{Operator: "operator", Decision: ap.VoteApprove, Authn: "webauthn", Hosted: &ap.HostedTap{PlanHash: hash, Actions: ap.ActionsAt(0)}})
					requireApprovalCode(t, err, ap.CodeRecordCorrupt)
				}
				_, err = e.Submit(ctx, key.ClientID, "", approvalDraftAt(1, clock.Wall()))
				requireApprovalCode(t, err, ap.CodeRecordCorrupt)
				if !bytes.Equal(before, stored()) {
					t.Fatal("the damaged row was changed")
				}
			}
		})
	}
}

// Making room passes over a damaged row and takes the next one.
func TestDamagedRowDoesNotStopMakingRoom(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, db, clock := approvalEngineFixture(t, true)
	approvalWorkerSink(e)
	e.config.MaxFullRows = 2
	for id := 1; id <= 2; id++ {
		if _, err := e.Submit(ctx, "client", "", approvalDraftAt(id, clock.Wall())); err != nil {
			t.Fatal(err)
		}
		approvalDeny(t, e, db, id)
		clock.Advance(5 * time.Second)
		if err := e.reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if e.flushPass(ctx) {
		t.Fatal("flush")
	}
	execSQL(t, db, `UPDATE approvals_v2 SET record_json='{}', next_due_at=NULL WHERE request_id='`+statetest.ID(1)+`'`)
	if _, err := e.Submit(ctx, "client", "", approvalDraftAt(3, clock.Wall())); err != nil {
		mutationEffect(t, "damaged-row-stops-making-room", "submit: %v", err)
	}
	if !readApproval(t, db, 2).Record.Header.Shed {
		t.Fatal("the healthy row did not make room")
	}
}

// Damaged requests of a revoked machine don't keep its other ones open.
func TestDamagedRowsDoNotKeepRevokedClientOpen(t *testing.T) {
	t.Parallel()
	const damaged = ap.FlushBatch + 50
	f := newMachineFixture(t)
	f.submitV2(t, laptopKey, "", 1)
	copyApprovals(t, f.db, statetest.ID(1), damaged, `record_json='{}', created_at=1, next_due_at=NULL`)
	f.revoke(t, "laptop")
	requireApprovalCode(t, f.e.reconcile(context.Background()), ap.CodeRecordCorrupt)
	requireApprovalCode(t, f.e.reconcile(context.Background()), ap.CodeRecordCorrupt)
	f.reconcile(t)
	if d := f.read(t, "laptop", 1).Record.Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
		t.Fatalf("the request of the revoked machine is open: %+v", d)
	}
}

// The first pass reports a damaged row; the next one has nothing left to do.
func TestDamagedRowDoesNotRepeatStartup(t *testing.T) {
	t.Parallel()
	e, db, _ := approvalEngineFixture(t, false)
	approvalWorkerSink(e)
	submitApproval(t, e, 1)
	execSQL(t, db, `UPDATE approvals_v2 SET record_json='{}'`)
	requireApprovalCode(t, e.reconcileStartup(context.Background()), ap.CodeRecordCorrupt)
	if err := e.reconcileStartup(context.Background()); err != nil {
		t.Fatalf("startup goes on for ever: %v", err)
	}
}

// More damaged rows than one page or one batch holds stand before the
// healthy ones, and one after them: every list still shows the healthy ones, up to the last.
func TestDamagedRowsDoNotHideOthers(t *testing.T) {
	t.Parallel()
	const damaged = hostedDenyAllPageSize + 50
	ctx := context.Background()
	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "state.db"), lockoutStart())
	h.admin()
	session := h.session("root")
	e := h.e
	var logs bytes.Buffer
	e.config.Logger = log.New(&logs, "", 0)
	keys := []sqlitestore.V2Key{submitV2ForClient(t, e, "client", 1), submitV2ForClient(t, e, "client", 2)}
	copyApprovals(t, h.db, statetest.ID(1), damaged, `record_json='{}', created_at=created_at-1`)
	execSQL(t, h.db, `UPDATE approvals_v2 SET created_at=created_at+2 WHERE request_id='copy-1'`)

	w := h.do("GET", "/ui/pending", session, nil)
	for _, key := range keys {
		row, err := h.db.ReadV2(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), row.RecordHandle) {
			mutationEffect(t, "damaged-rows-hide-others", "pending page: %d %.200s", w.Code, w.Body)
		}
	}
	snapshot := h.denyAllSnapshot(session)
	if snapshot.Code != 200 || len(decodeDenyAllSnapshot(t, snapshot).Items) != len(keys) {
		mutationEffect(t, "damaged-rows-hide-others", "deny all: %d %.200s", snapshot.Code, snapshot.Body)
	}
	if list, err := e.List(ctx, "client", "local-uid:1000", nil, 10); err != nil || len(list) != len(keys) {
		mutationEffect(t, "damaged-rows-hide-others", "the machine's list: %d, %v", len(list), err)
	}
	if got := strings.Count(logs.String(), "damaged approval record skipped"); got != damaged {
		t.Errorf("%d rows logged; want each of %d once", got, damaged)
	}

	execSQL(t, h.db, `UPDATE approvals_v2 SET decision_status='denied', decided_at=created_at+10 WHERE record_json='{}'`)
	if w := h.do("GET", "/ui/audit", session, nil); w.Code != 200 {
		mutationEffect(t, "damaged-rows-hide-others", "audit page: %d %.200s", w.Code, w.Body)
	}
}

// A deadline of the wrong type damages its row, not the submits of the others.
func TestDeadlineOfWrongTypeStopsNoSubmit(t *testing.T) {
	t.Parallel()
	e, db, clock := approvalEngineFixture(t, false)
	submitApproval(t, e, 1)
	execSQL(t, db, `UPDATE approvals_v2 SET next_due_at=1.5`)
	if _, err := e.Submit(context.Background(), "other", "", approvalDraftAt(2, clock.Wall())); err != nil {
		mutationEffect(t, "damaged-row-stops-submits", "submit: %v", err)
	}
	_, err := db.ReadV2(context.Background(), approvalKey(1))
	requireApprovalCode(t, err, ap.CodeRecordCorrupt)
}
