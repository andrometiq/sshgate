package hosted

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// --- What a revoke or a rotation stops at once ---

// beforeNth runs hook once, right before the nth transaction begins.
type beforeNth struct {
	*sqlitestore.DB
	n     atomic.Int32
	hook  func()
	fired atomic.Bool
}

func (s *beforeNth) BeginV2(ctx context.Context) (*sql.Tx, error) {
	if s.n.Add(-1) == 0 {
		s.fired.Store(true)
		s.hook()
	}
	return s.DB.BeginV2(ctx)
}

type hookedInsert struct {
	store.Store
	hook func()
}

func (s hookedInsert) Insert(ctx context.Context, r *store.Request) error {
	s.hook()
	return s.Store.Insert(ctx, r)
}

// The machine is let in, and shut out before its transaction. Nothing of what it
// asked for happens, and the answer is that of a wrong key.
func TestCallerCheckedInside(t *testing.T) {
	t.Parallel()
	ends := map[string]func(*testing.T, machineFixture){
		"revoked": func(t *testing.T, f machineFixture) { f.revoke(t, "laptop") },
		"rotated": func(t *testing.T, f machineFixture) { f.rotate(t, "laptop", "key-new") },
	}
	target := aw.HostedRoot + "/" + statetest.ID(1)
	type call func() *httptest.ResponseRecorder
	for name, prepare := range map[string]func(*testing.T, machineFixture) call{
		"submit": func(t *testing.T, f machineFixture) call {
			body := f.submitBody(t, "", 1)
			return func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", aw.HostedRoot, body) }
		},
		"repeated submit": func(t *testing.T, f machineFixture) call {
			body := f.submitBody(t, "", 1)
			f.submitV2(t, laptopKey, "", 1)
			return func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", aw.HostedRoot, body) }
		},
		"claim": func(t *testing.T, f machineFixture) call {
			f.submitV2(t, laptopKey, "", 1)
			body := claimBody(t, f.decide(t, "laptop", 1, ap.VoteApprove))
			return func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", target+"/claim", body) }
		},
		"repeated claim": func(t *testing.T, f machineFixture) call {
			f.submitV2(t, laptopKey, "", 1)
			body := claimBody(t, f.decide(t, "laptop", 1, ap.VoteApprove))
			approvalHTTPResponse(t, aw.KindClaim, f.do(laptopKey, "POST", target+"/claim", body))
			return func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", target+"/claim", body) }
		},
		"report": func(t *testing.T, f machineFixture) call {
			f.submitV2(t, laptopKey, "", 1)
			claim := f.decide(t, "laptop", 1, ap.VoteApprove)
			approvalHTTPResponse(t, aw.KindClaim, f.do(laptopKey, "POST", target+"/claim", claimBody(t, claim)))
			body := reportBody(t, claim)
			return func() *httptest.ResponseRecorder { return f.do(laptopKey, "POST", target+"/report", body) }
		},
		"ask": func(t *testing.T, f machineFixture) call {
			f.setList(t, true, "web-1")
			return func() *httptest.ResponseRecorder {
				return f.sendAsk(t, laptopKey, "", f.askFor(1, "web-1", "true"))
			}
		},
		"cancel": func(t *testing.T, f machineFixture) call {
			f.setList(t, true, "web-1")
			f.mustAsk(t, f.askFor(1, "web-1", "true"))
			return func() *httptest.ResponseRecorder {
				return f.sendCancel(t, laptopKey, "", 1, statetest.Token(statetest.ID(1)))
			}
		},
	} {
		for how, end := range ends {
			t.Run(name+" "+how, func(t *testing.T) {
				t.Parallel()
				// Whichever of the call's transactions comes after the end, it stops there.
				for n := int32(1); ; n++ {
					f := newMachineFixture(t)
					send := prepare(t, f)
					before, _ := f.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: "laptop", RequestID: statetest.ID(1)})
					hooked := &beforeNth{DB: f.db, hook: func() { end(t, f) }}
					hooked.n.Store(n)
					f.e.config.Store = hooked
					w := send()
					if !hooked.fired.Load() {
						if n == 1 || w.Code != 200 {
							t.Fatalf("the call has %d transactions and answers %d %s", n-1, w.Code, w.Body)
						}
						return
					}
					if w.Code != 401 {
						mutationEffect(t, "shut-out-caller-answered", "shut out before transaction %d: %d %s", n, w.Code, w.Body)
					}
					requirePlain401(t, w)
					after, err := f.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: "laptop", RequestID: statetest.ID(1)})
					if before == nil && !errors.Is(err, store.ErrNotFound) || before != nil && !bytes.Equal(before.RecordJSON, after.RecordJSON) {
						t.Errorf("before transaction %d: the record changed: %v", n, err)
					}
				}
			})
		}
	}
	for how, end := range ends {
		t.Run("between signing and commit "+how, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			f.submitV2(t, laptopKey, "", 1)
			claim := f.decide(t, "laptop", 1, ap.VoteApprove)
			before := f.read(t, "laptop", 1).RecordJSON
			signed := 0
			f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
				signed++
				end(t, f)
				return []string{approvalHTTPSignature}, nil
			})
			w := f.do(laptopKey, "POST", target+"/claim", claimBody(t, claim))
			if w.Code != 401 {
				mutationEffect(t, "shut-out-caller-answered", "shut out while it was signed: %d %s", w.Code, w.Body)
			}
			requirePlain401(t, w)
			if signed != 1 || !bytes.Equal(before, f.read(t, "laptop", 1).RecordJSON) {
				t.Errorf("signed %d times; the signatures must not be stored", signed)
			}
		})
		t.Run("v1 insert "+how, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			f.s.Store = hookedInsert{f.db, func() { end(t, f) }}
			w := f.do(laptopKey, "POST", "/v1/sign", []byte(v1Body))
			if w.Code != 401 {
				mutationEffect(t, "shut-out-caller-answered", "shut out before the insert: %d %s", w.Code, w.Body)
			}
			requirePlain401(t, w)
			if rows, err := f.db.RecentAudit(context.Background(), 10); err != nil || len(rows) != 0 {
				t.Errorf("stored: %+v, %v", rows, err)
			}
		})
	}
	t.Run("no caller", func(t *testing.T) {
		t.Parallel()
		f := newMachineFixture(t)
		if _, err := f.e.Submit(context.Background(), "client", "", approvalDraft(1)); !errors.Is(err, store.ErrClientRevoked) {
			t.Errorf("submit without a caller: %v", err)
		}
	})
	t.Run("broken database", func(t *testing.T) {
		t.Parallel()
		f := newMachineFixture(t)
		body := f.submitBody(t, "", 1)
		hooked := &beforeNth{DB: f.db, hook: func() { f.exec(t, `ALTER TABLE machine_clients RENAME COLUMN token_sha256 TO gone`) }}
		hooked.n.Store(1)
		f.e.config.Store = hooked
		approvalHTTPError(t, f.do(laptopKey, "POST", aw.HostedRoot, body), ap.CodeStorageUncertain)
	})
}

// --- What the worker ends ---

func TestSweepEndsRevokedClient(t *testing.T) {
	t.Parallel()
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMachineFixture(t)
			keys := map[string]string{"client": clientKey, "laptop": laptopKey}
			for client, key := range keys {
				for id := 1; id <= 5; id++ { // pending, approved, claimed, denied, reported
					f.submitV2(t, key, "", id)
				}
				f.decide(t, client, 2, ap.VoteApprove)
				f.decide(t, client, 4, ap.VoteDeny)
				for _, id := range []int{3, 5} {
					claim := f.decide(t, client, id, ap.VoteApprove)
					target := aw.HostedRoot + "/" + statetest.ID(id)
					approvalHTTPResponse(t, aw.KindClaim, f.do(key, "POST", target+"/claim", claimBody(t, claim)))
					if id == 5 {
						approvalHTTPResponse(t, aw.KindReport, f.do(key, "POST", target+"/report", reportBody(t, claim)))
					}
				}
				f.putV1(t, client+"-pending", client, key)
				f.putV1(t, client+"-approved", client, key)
				if err := f.db.UpdateStatus(ctx, client+"-approved", store.StatusApproved, []byte(`[{"cmd":"true","sig":"s"}]`), "operator"); err != nil {
					t.Fatal(err)
				}
			}
			snapshot := func(client string, ids ...int) string {
				out := ""
				for _, id := range ids {
					out += string(f.read(t, client, id).RecordJSON) + "\n"
				}
				return out
			}
			others, done := snapshot("client", 1, 2, 3, 4, 5), snapshot("laptop", 4, 5)
			f.revoke(t, "laptop")
			if restart {
				e, err := NewApprovalV2Engine(ApprovalV2Config{Store: f.db, MachineClients: f.db, Clock: f.clock, Freezer: &approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshot{}})
				if err != nil {
					t.Fatal(err)
				}
				approvalWorkerSink(e)
				f.e = e
			}
			if err := f.e.reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if open, err := f.db.OpenOfRevokedClients(ctx, 10); err != nil || len(open) != 0 {
				t.Errorf("still open: %+v, %v", open, err)
			}
			pending := f.read(t, "laptop", 1).Record.Header
			if pending.Decision == nil || pending.Decision.Status != ap.ApprovalCanceled || pending.Decision.DecidedBy != "root" {
				t.Errorf("pending: %+v", pending.Decision)
			}
			for _, id := range []int{2, 3} {
				header := f.read(t, "laptop", id).Record.Header
				byRoot := slices.ContainsFunc(header.Outbox, func(e ap.OutboxEvent) bool { return e.Kind == ap.EventRevoked && e.Operator == "root" })
				if header.RevokedAt == nil || !byRoot || strings.Contains(string(f.read(t, "laptop", id).RecordJSON), approvalHTTPSignature) {
					t.Errorf("approved %d: revoked at %v, by root %v", id, header.RevokedAt, byRoot)
				}
			}
			if row := f.v1(t, "laptop-pending"); row.Status != store.StatusDenied || row.TerminalReason != "canceled" {
				t.Errorf("v1 pending: %+v", row)
			}
			canceled := 0
			for key, evidence := range outboxRows(t, f.db) {
				if strings.HasPrefix(key, "legacy-cancel:") {
					canceled++
					if !strings.Contains(evidence, `"root"`) {
						t.Errorf("not in the revoker's name: %s", evidence)
					}
				}
			}
			if canceled != 1 || f.v1(t, "laptop-approved").Status != store.StatusApproved {
				t.Errorf("%d v1 requests canceled", canceled)
			}
			if snapshot("client", 1, 2, 3, 4, 5) != others || f.v1(t, "client-pending").Status != store.StatusPending {
				t.Error("another client's requests changed")
			}
			if snapshot("laptop", 4, 5) != done {
				t.Error("finished requests changed")
			}
		})
	}
}

func TestSweepEndsLiveGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMachineFixture(t)
	key := sqlitestore.V2Key{ClientID: "laptop", RequestID: statetest.ID(1)}
	draft := statetest.GrantDraft(statetest.ID(1), "web-1", 24*time.Hour, f.clock.Wall())
	target := approvalDraft(1).CommandJob.Steps[0].Target
	draft.StandingGrant.TrustedHostFingerprint, draft.StandingGrant.RegistryEntryDigest = target.TrustedHostFingerprint, target.Digest()
	caller := context.WithValue(ctx, machineCallerContextKey{}, machineCaller{"laptop", tokenSHA256(laptopKey)})
	if _, err := f.e.Submit(caller, "laptop", "", draft); err != nil {
		t.Fatal(err)
	}
	f.decide(t, "laptop", 1, ap.VoteApprove)
	if !f.e.grantLive(f.read(t, "laptop", 1).Record) {
		t.Fatal("no live grant")
	}
	f.revoke(t, "laptop")
	if err := f.e.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	row, err := f.db.ReadV2(ctx, key)
	if err != nil || row.Record.Header.RevokedAt == nil || f.e.grantLive(row.Record) {
		t.Fatalf("grant: %+v, %v", row.Record.Header, err)
	}
}

type failingGet struct {
	*sqlitestore.DB
	id string
}

func (s failingGet) GetV2(ctx context.Context, tx *sql.Tx, key sqlitestore.V2Key) (*sqlitestore.V2Row, error) {
	if key.RequestID == s.id {
		return nil, errors.New("injected")
	}
	return s.DB.GetV2(ctx, tx, key)
}

func TestSweepGoesOnAfterAFailure(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	f.submitV2(t, laptopKey, "", 1)
	f.submitV2(t, laptopKey, "", 2)
	f.putV1(t, "v1", "laptop", laptopKey)
	f.revoke(t, "laptop")
	f.e.config.Store = failingGet{f.db, statetest.ID(1)}
	if err := f.e.endRevokedClients(context.Background()); err == nil {
		t.Error("the failure isn't reported")
	}
	if f.read(t, "laptop", 1).Record.Header.Decision != nil || f.read(t, "laptop", 2).Record.Header.Decision == nil || f.v1(t, "v1").Status != store.StatusDenied {
		t.Error("one request held up the others")
	}
	f.e.config.Store = f.db
	if err := f.e.endRevokedClients(context.Background()); err != nil || f.read(t, "laptop", 1).Record.Header.Decision == nil {
		t.Errorf("the next pass: %v", err)
	}
}

// Many calls of one machine while it is revoked and the worker runs: each is
// answered or refused, none gets in after the revoke, and nothing stays open.
func TestRevokeDuringRequests(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	f := newMachineFixture(t)
	f.submitV2(t, laptopKey, "", 1)
	claim := claimBody(t, f.decide(t, "laptop", 1, ap.VoteApprove))
	stopped := make(chan error, 1)
	go func() { stopped <- f.e.Run(ctx) }()
	defer func() { cancel(); <-stopped }()

	var revoked atomic.Bool
	var callers sync.WaitGroup
	for worker := range 6 {
		callers.Add(1)
		bodies := make([][]byte, 20) // together under the cap on open requests
		for i := range bodies {
			bodies[i] = f.submitBody(t, "", 100*(worker+1)+i)
		}
		go func() {
			defer callers.Done()
			for _, body := range bodies {
				late := revoked.Load()
				var w *httptest.ResponseRecorder
				switch worker % 3 {
				case 0:
					w = f.do(laptopKey, "POST", aw.HostedRoot, body)
				case 1:
					w = f.do(laptopKey, "POST", aw.HostedRoot+"/"+statetest.ID(1)+"/claim", claim)
				default:
					w = f.do(laptopKey, "POST", "/v1/sign", []byte(v1Body))
				}
				switch {
				case w.Code == 401:
				case late:
					t.Errorf("let in after the revoke: %d %s", w.Code, w.Body)
				case w.Code != 200 && w.Code != 202 && w.Code != 503: // 503: busy
					t.Errorf("answer %d %s", w.Code, w.Body)
				}
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	f.revoke(t, "laptop")
	revoked.Store(true)
	callers.Wait()
	deadline := time.Now().Add(20 * time.Second)
	for {
		open, err := f.db.OpenOfRevokedClients(context.Background(), 256)
		if err != nil {
			t.Fatal(err)
		}
		if len(open) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still open: %+v", open)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if strings.Contains(string(f.read(t, "laptop", 1).RecordJSON), approvalHTTPSignature) {
		t.Error("signatures are still held")
	}
}

// --- Shares of the rows ---

// settle hands over the audit lines, after which a decided request may make room.
func (f machineFixture) settle(t *testing.T) {
	t.Helper()
	f.clock.Advance(6 * time.Second)
	if err := f.e.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.e.flushPass(context.Background()) {
		t.Fatal("flush")
	}
}

func (f machineFixture) denied(t *testing.T, client, key string, id int) {
	t.Helper()
	f.submitV2(t, key, "", id)
	f.decide(t, client, id, ap.VoteDeny)
	f.settle(t)
}

// rows describes the stored requests in the order of their ids: f with details,
// s without.
func (f machineFixture) rows(t *testing.T, client string) string {
	t.Helper()
	list, err := f.db.ListV2(context.Background(), client, "", nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range list {
		state := "f"
		if row.Record.Header.Shed {
			state = "s"
		}
		var id int
		for id = 1; statetest.ID(id) != row.Key.RequestID; id++ {
		}
		out = append(out, fmt.Sprintf("%02d%s", id, state))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (f machineFixture) requireRows(t *testing.T, client, laptop string) {
	t.Helper()
	if got := f.rows(t, "client"); got != client {
		t.Errorf("rows of client: %q, want %q", got, client)
	}
	if got := f.rows(t, "laptop"); got != laptop {
		t.Errorf("rows of laptop: %q, want %q", got, laptop)
	}
}

func (f machineFixture) requireFull(t *testing.T, key string, id int) {
	t.Helper()
	approvalHTTPError(t, f.do(key, "POST", aw.HostedRoot, f.submitBody(t, "", id)), ap.CodeQueueFull)
}

func TestRowShare(t *testing.T) {
	t.Parallel()
	fixture := func(t *testing.T, full, all int64) machineFixture {
		f := newMachineFixture(t)
		f.e.config.MaxFullRows, f.e.config.MaxRows = full, all
		return f
	}
	t.Run("one at both ceilings", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 4, 8) // a share: 2 with details, 4 rows
		f.denied(t, "client", clientKey, 1)
		for id := 11; id <= 14; id++ {
			f.denied(t, "laptop", laptopKey, id)
		}
		f.requireRows(t, "01f", "11s 12s 13f 14f")
		f.requireFull(t, laptopKey, 15)
		f.requireRows(t, "01f", "11s 12s 13s 14f")
		for id := 2; id <= 4; id++ {
			f.denied(t, "client", clientKey, id)
		}
		f.requireRows(t, "01s 02s 03f 04f", "11s 12s 13s 14f")
		f.requireFull(t, clientKey, 5)
	})
	t.Run("pending requests can't be shed", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 4, 100)
		f.denied(t, "client", clientKey, 1)
		f.submitV2(t, laptopKey, "", 11)
		f.submitV2(t, laptopKey, "", 12)
		f.requireFull(t, laptopKey, 13)
		f.requireRows(t, "01f", "11f 12f")
	})
	t.Run("a client added later", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 8, 100)
		for id := 1; id <= 4; id++ {
			f.denied(t, "client", clientKey, id)
		}
		f.e.config.MaxFullRows = 4 // now a share is 2 and client is over it
		f.submitV2(t, laptopKey, "", 11)
		f.requireRows(t, "01s 02f 03f 04f", "11f")
		f.submitV2(t, laptopKey, "", 12)
		f.requireRows(t, "01s 02s 03f 04f", "11f 12f")
		f.requireFull(t, laptopKey, 13)
	})
	t.Run("shut out before its submit", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 8, 100)
		for id := 1; id <= 4; id++ {
			f.denied(t, "client", clientKey, id)
		}
		f.e.config.MaxFullRows = 4
		hooked := &beforeNth{DB: f.db, hook: func() { f.rotate(t, "laptop", "key-new") }}
		hooked.n.Store(1)
		f.e.config.Store = hooked
		requirePlain401(t, f.do(laptopKey, "POST", aw.HostedRoot, f.submitBody(t, "", 11)))
		f.requireRows(t, "01f 02f 03f 04f", "")
	})
	t.Run("past a ceiling full of pending requests", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 8, 8)
		for id := 1; id <= 4; id++ {
			f.submitV2(t, clientKey, "", id)
		}
		f.e.config.MaxFullRows, f.e.config.MaxRows = 4, 4
		f.submitV2(t, laptopKey, "", 11)
		f.submitV2(t, laptopKey, "", 12)
		f.requireFull(t, laptopKey, 13)
		f.requireFull(t, clientKey, 5)
		f.requireRows(t, "01f 02f 03f 04f", "11f 12f")
	})
	t.Run("after a revoke", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 4, 100)
		for id := 1; id <= 2; id++ {
			f.denied(t, "client", clientKey, id)
			f.denied(t, "laptop", laptopKey, 10+id)
		}
		f.revoke(t, "laptop")
		f.denied(t, "client", clientKey, 3)
		f.denied(t, "client", clientKey, 4)
		f.requireRows(t, "01f 02f 03f 04f", "11s 12s")
		f.denied(t, "client", clientKey, 5)
		f.requireRows(t, "01s 02f 03f 04f 05f", "11s 12s")
	})
	t.Run("alone", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 4, 5)
		f.revoke(t, "laptop")
		for id := 1; id <= 5; id++ {
			f.denied(t, "client", clientKey, id)
		}
		f.requireRows(t, "01s 02f 03f 04f 05f", "")
		f.requireFull(t, clientKey, 6)
	})
	t.Run("whole rows, with a maximal age", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 8, 8)
		f.e.config.Settings.MaxAge = 30 * 24 * time.Hour
		for id := 1; id <= 4; id++ {
			f.denied(t, "client", clientKey, id)
		}
		f.e.config.MaxFullRows, f.e.config.MaxRows = 4, 4
		f.clock.Advance(25 * time.Hour)
		f.submitV2(t, laptopKey, "", 11)
		f.requireRows(t, "02f 03f 04f", "11f")
	})
	t.Run("a row that must stay is passed over", func(t *testing.T) {
		t.Parallel()
		f := fixture(t, 8, 100)
		// Row 1 is decided but still live (approved and within pickup window),
		// so it cannot be shed; rows 2-5 are settled denials.
		f.submitV2(t, clientKey, "", 1)
		f.decide(t, "client", 1, ap.VoteApprove)
		for id := 2; id <= 5; id++ {
			f.denied(t, "client", clientKey, id)
		}
		// Add two more machines -> 4 clients, full share drops to 2.
		// Rows 2-5 must go, so that the new row 6 fits beside row 1.
		f.add(t, "m3", "key-m3", "other")
		f.add(t, "m4", "key-m4", "other")
		f.submitV2(t, clientKey, "", 6)
		f.requireRows(t, "01f 02s 03s 04s 05s 06f", "")
	})
}

// Between the list of what may go and the transaction that takes it, the shares
// can grow and the total can fall.
func TestShedRechecksShare(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	as := func(client string) context.Context {
		return context.WithValue(ctx, machineCallerContextKey{}, machineCaller{Client: client})
	}
	for name, tc := range map[string]struct {
		ctx    context.Context
		full   int64
		revoke bool
		shed   bool
	}{
		"total at the ceiling, at its share":      {as("laptop"), 4, false, true},
		"total at the ceiling, under a new share": {as("laptop"), 4, true, false},
		"total under the ceiling, for another":    {as("laptop"), 5, false, false},
		"total under the ceiling, for itself":     {as("client"), 5, false, true},
		"under its share, for itself":             {as("client"), 6, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			for id := 1; id <= 2; id++ {
				f.denied(t, "client", clientKey, id)
				f.denied(t, "laptop", laptopKey, 10+id)
			}
			f.e.config.MaxFullRows, f.e.config.MaxRows = tc.full, tc.full
			if tc.revoke {
				f.revoke(t, "laptop")
			}
			key := f.read(t, "client", 1).Key
			if _, _, err := f.e.reclaim(tc.ctx, key, false, true); err != nil {
				t.Fatal(err)
			}
			got := f.read(t, "client", 1).Record.Header.Shed
			if got && !tc.shed {
				mutationEffect(t, "shed-below-share", "the details are gone")
			}
			if got != tc.shed {
				t.Errorf("shed %v, want %v", got, tc.shed)
			}
			f.e.config.Settings.MaxAge = 30 * 24 * time.Hour
			f.clock.Advance(25 * time.Hour)
			_, answer, err := f.e.reclaim(tc.ctx, key, true, true)
			if answer.Removed && !tc.shed {
				mutationEffect(t, "deleted-below-share", "the row is gone")
			}
			if err != nil || answer.Removed != tc.shed {
				t.Errorf("removed %v, want %v: %v", answer.Removed, tc.shed, err)
			}
		})
	}
}

func TestRowCeilingWarningNamesClients(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	f.submitV2(t, laptopKey, "", 11)
	f.submitV2(t, laptopKey, "", 12)
	for ceiling, want := range map[int64]string{
		6: "",
		4: "approval row ceiling: raise --approval-max-rows or set --approval-max-age; no share left: laptop",
		2: "approval row ceiling: raise --approval-max-rows or set --approval-max-age; no share left: laptop",
	} {
		f.e.config.MaxRows = ceiling
		if got, err := f.e.rowCeilingWarning(context.Background()); err != nil || got != want {
			t.Errorf("ceiling %d: %q, %v", ceiling, got, err)
		}
	}
	f.revoke(t, "laptop")
	f.e.config.MaxRows = 2
	if got, err := f.e.rowCeilingWarning(context.Background()); err != nil || !strings.HasSuffix(got, "--approval-max-age") {
		t.Errorf("full with rows of a revoked client: %q, %v", got, err)
	}
}

// --- The owner in the votes ---

// ownedRequests puts one request of each plane under every name: "client",
// whose owner has its name; "laptop" and "desk", both owned by "other"; and
// "late", whose requests are older than its row.
func ownedRequests(t *testing.T) machineFixture {
	t.Helper()
	f := newMachineFixture(t)
	f.add(t, "desk", "key-desk", "other")
	f.e.config.MachineClients = nil
	if _, err := f.e.Submit(context.Background(), "late", "", approvalDraft(1)); err != nil {
		t.Fatal(err)
	}
	f.putV1(t, "late", "late", "key-late")
	f.e.config.MachineClients = f.db
	f.add(t, "late", "key-late", "other")
	for client, key := range map[string]string{"client": clientKey, "laptop": laptopKey, "desk": "key-desk"} {
		f.submitV2(t, key, "", 1)
		f.putV1(t, client, client, key)
	}
	for _, client := range []string{"client", "laptop", "desk", "late"} {
		f.assisted(t, client, 1)
	}
	return f
}

var ownerOf = map[string]string{"client": "client", "laptop": "other", "desk": "other", "late": "other"}

func TestOwnerApprovalDoesNotCount(t *testing.T) {
	t.Parallel()
	t.Run("page vote", func(t *testing.T) {
		f := ownedRequests(t)
		for client, owner := range ownerOf {
			w := f.voteV2(t, owner, "approve", client, 1)
			if f.read(t, client, 1).Record.Header.Decision != nil {
				mutationEffect(t, "owner-approved-own-v2", "%s: %s", client, w.Body)
			}
			if w.Code != 200 {
				t.Errorf("v2 %s: %d %s", client, w.Code, w.Body)
			}
			w = f.voteV1(t, owner, "approve", client)
			if f.v1(t, client).Status != store.StatusPending {
				mutationEffect(t, "owner-approved-own-v1", "%s: %s", client, w.Body)
			}
			if w.Code != 200 {
				t.Errorf("v1 %s: %d %s", client, w.Code, w.Body)
			}
		}
		// An operator who owns another machine is no owner here.
		for client := range ownerOf {
			voter := "operator"
			if client == "client" {
				voter = "other"
			}
			if w := f.voteV2(t, voter, "approve", client, 1); w.Code != 200 {
				t.Errorf("v2 %s: %d %s", client, w.Code, w.Body)
			}
			if decision := f.read(t, client, 1).Record.Header.Decision; decision == nil || decision.Status != ap.ApprovalApproved || decision.DecidedBy != voter {
				t.Errorf("v2 %s: %+v", client, decision)
			}
			if w := f.voteV1(t, voter, "approve", client); w.Code != 200 || f.v1(t, client).Status != store.StatusApproved || f.v1(t, client).ApprovedBy != voter {
				t.Errorf("v1 %s: %d %s: %+v", client, w.Code, w.Body, f.v1(t, client).Status)
			}
		}
	})
	t.Run("engine vote", func(t *testing.T) {
		f := newMachineFixture(t)
		f.submitV2(t, laptopKey, "", 1)
		header := f.assisted(t, "laptop", 1).Record.Header
		vote := ap.CastVote{Operator: "other", Decision: ap.VoteApprove, Authn: "session",
			Hosted: &ap.HostedTap{PlanHash: header.PlanHash, Revision: 1, Digest: header.Assist.Digest, Actions: ap.ActionsAt(1)}}
		if _, err := f.e.Vote(context.Background(), f.read(t, "laptop", 1).Key, vote); err != nil {
			t.Fatal(err)
		}
		after := f.read(t, "laptop", 1).Record.Header
		if after.Decision != nil {
			mutationEffect(t, "owner-approved-own-v2", "decision %+v", after.Decision)
		}
		if len(after.Votes) != 1 {
			t.Errorf("%d votes", len(after.Votes))
		}
	})
	t.Run("self-approval allowed", func(t *testing.T) {
		f := ownedRequests(t)
		f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = true
		for client, owner := range ownerOf {
			f.voteV2(t, owner, "approve", client, 1)
			f.voteV1(t, owner, "approve", client)
			if f.read(t, client, 1).Record.Header.Decision == nil || f.v1(t, client).Status != store.StatusApproved {
				t.Errorf("%s: the approval didn't count", client)
			}
		}
	})
}

// An owner can only make v1's rule stricter, whatever the votes and flags.
func TestOwnerNeverLoosensV1(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewSource(1))
	names := []string{"client", "other", "a", "b", "c"}
	stricter := 0
	for range 20000 {
		var votes []store.Vote
		for range random.Intn(6) {
			votes = append(votes, store.Vote{Operator: names[random.Intn(len(names))], Decision: []store.Decision{store.DecisionApprove, store.DecisionDeny}[random.Intn(2)]})
		}
		policy := ApprovalPolicy{RequiredApprovals: 1 + random.Intn(3), DenyVeto: random.Intn(2) == 0, AllowSelfApprove: random.Intn(2) == 0, Requester: "client"}
		without := Decide(policy, votes)
		owned := policy
		owned.Owner = "other"
		with := Decide(owned, votes)
		if with != without && (without != DecisionApproved || with != DecisionPending || policy.AllowSelfApprove) {
			t.Fatalf("%+v with %+v: %s becomes %s", policy, votes, without, with)
		}
		if with != without {
			stricter++
		}
	}
	if stricter == 0 {
		t.Fatal("the owner never mattered")
	}
}

func TestOwnerDenyCounts(t *testing.T) {
	t.Parallel()
	f := ownedRequests(t)
	for client, owner := range ownerOf {
		if w := f.voteV2(t, owner, "deny", client, 1); w.Code != 200 {
			t.Errorf("v2 %s: %d %s", client, w.Code, w.Body)
		}
		if decision := f.read(t, client, 1).Record.Header.Decision; decision == nil || decision.Status != ap.ApprovalDenied || decision.DecidedBy != owner {
			t.Errorf("v2 %s: %+v", client, decision)
		}
		w := f.voteV1(t, owner, "deny", client)
		if w.Code == 200 && f.v1(t, client).Status == store.StatusPending {
			mutationEffect(t, "owner-deny-ignored-v1", "%s: %s", client, w.Body)
		}
		if w.Code != 200 || f.v1(t, client).Status != store.StatusDenied {
			t.Errorf("v1 %s: %d %s: %+v", client, w.Code, w.Body, f.v1(t, client).Status)
		}
	}
}

func TestOwnerReadFailureRefusesVote(t *testing.T) {
	t.Parallel()
	const broken, whole = `ALTER TABLE machine_clients RENAME COLUMN owner TO gone`, `ALTER TABLE machine_clients RENAME COLUMN gone TO owner`
	for _, decision := range []string{"approve", "deny"} {
		t.Run(decision, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			f.submitV2(t, laptopKey, "", 1)
			row := f.assisted(t, "laptop", 1)
			f.putV1(t, "v1", "laptop", laptopKey)
			untouched := func(what string) {
				t.Helper()
				if !bytes.Equal(row.RecordJSON, f.read(t, "laptop", 1).RecordJSON) {
					t.Errorf("%s changed the v2 record", what)
				}
				votes := 0
				tx, err := f.db.BeginV2(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err := tx.QueryRow(`SELECT count(*) FROM approvals`).Scan(&votes); err != nil || votes != 0 || f.v1(t, "v1").Status != store.StatusPending {
					t.Errorf("%s left %d v1 votes, %v", what, votes, err)
				}
			}
			f.exec(t, broken)
			if w := f.voteV2(t, "operator", decision, "laptop", 1); w.Code != 503 {
				t.Errorf("v2: %d %s", w.Code, w.Body)
			}
			if w := f.voteV1(t, "operator", decision, "v1"); w.Code != 500 {
				t.Errorf("v1: %d %s", w.Code, w.Body)
			}
			header := row.Record.Header
			_, err := f.e.Vote(context.Background(), row.Key, ap.CastVote{Operator: "operator", Decision: decision, Authn: "session",
				Hosted: &ap.HostedTap{PlanHash: header.PlanHash, Revision: 1, Digest: header.Assist.Digest, Actions: ap.ActionsAt(1)}})
			requireApprovalCode(t, err, ap.CodeStorageUncertain)
			untouched("a failed read")

			// The page's vote has two transactions; the second reads the owner again.
			f.exec(t, whole)
			hooked := &beforeNth{DB: f.db, hook: func() { f.exec(t, broken) }}
			hooked.n.Store(2)
			f.e.config.Store = hooked
			if w := f.voteV2(t, "operator", decision, "laptop", 1); w.Code != 503 || !hooked.fired.Load() {
				t.Errorf("v2, second transaction: %d %s", w.Code, w.Body)
			}
			untouched("a failed second read")
			f.exec(t, whole)
			f.e.config.Store = f.db
			f.voteV2(t, "operator", decision, "laptop", 1)
			f.voteV1(t, "operator", decision, "v1")
			if f.read(t, "laptop", 1).Record.Header.Decision == nil || f.v1(t, "v1").Status == store.StatusPending {
				t.Error("the vote doesn't work again")
			}
		})
	}
}

// --- Audit rows ---

func TestClientAuditRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMachineFixture(t) // imported and added
	f.rotate(t, "laptop", "k3")
	f.rotate(t, "laptop", "k4") // in the same second
	f.revoke(t, "laptop")
	if _, err := New(machineConfig(t, f.db, "another file key")); err != nil {
		t.Fatal(err)
	}
	f.putV1(t, "v1", "client", "another file key")
	if _, _, err := f.db.CancelLegacy(ctx, "v1", f.clock.Wall(), "root"); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO legacy_expiry_outbox(event_key,request_id,resolved_at,evidence) VALUES('machine-client:rotated:x:bad','',1,'[]')`)
	before := outboxRows(t, f.db)
	if len(before) != 8 {
		t.Fatalf("outbox: %v", before)
	}

	// Nothing has read the outbox so far, as while the service is stopped. A sink
	// that fails loses nothing.
	f.e.config.AuditSink = approvalSinkFunc(func(context.Context, signerkit.AuditCall) error { return errors.New("sink down") })
	if err := f.e.flushLegacyAudit(ctx); err == nil || len(outboxRows(t, f.db)) != len(before) {
		t.Fatalf("a failed sink: %v, %d rows left", err, len(outboxRows(t, f.db)))
	}
	var logged bytes.Buffer
	f.e.config.Logger = log.New(&logged, "", 0)
	var got, lines []string
	f.e.config.AuditSink = approvalSinkFunc(func(_ context.Context, call signerkit.AuditCall) error {
		if call.MachineClient == nil {
			got = append(got, call.Lifecycle)
			return nil
		}
		if call.LegacyExpiry != nil || call.RequestID != "" || call.Time.IsZero() || before[call.MachineClient.EventKey] == "" {
			t.Errorf("audit line: %+v", call)
		}
		by := call.Reason
		if call.Operator != nil {
			by += "operator " + call.Operator.ID
		}
		got = append(got, strings.Join([]string{call.Lifecycle, call.MachineClient.ID, call.MachineClient.Owner, by}, "|"))
		line, err := json.Marshal(call)
		lines = append(lines, string(line))
		return err
	})
	if err := f.e.flushLegacyAudit(ctx); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{
		"client-added|laptop|other|command",
		"client-imported|client|client|key file",
		"client-key-replaced|client|client|key file",
		"client-revoked|laptop|other|operator root",
		"client-rotated|laptop|other|command",
		"client-rotated|laptop|other|command",
		"client-rotated|||evidence_malformed",
		"legacy-canceled",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("audit lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rest := outboxRows(t, f.db); len(rest) != 0 {
		t.Errorf("left in the outbox: %v", rest)
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, `"machine_client":{"event_key":"machine-client:imported:`) || !strings.Contains(all, `"id":"laptop","owner":"other"`) || strings.Contains(all, "legacy-expired") {
		t.Errorf("lines: %s", all)
	}
	if !strings.Contains(logged.String(), "machine-client:rotated:x:bad") {
		t.Errorf("log: %s", logged.String())
	}
	for _, key := range []string{clientKey, laptopKey, "k3", "k4", "another file key"} {
		if strings.Contains(all, tokenSHA256(key)) || strings.Contains(all, key) {
			t.Error("a key or its hash is in the audit log")
		}
	}
}
