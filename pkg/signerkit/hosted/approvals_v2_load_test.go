package hosted

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// openCopies fills client's requests with n open copies of its decided id 1.
func (f machineFixture) openCopies(t *testing.T, client, key string, n int) {
	t.Helper()
	f.denied(t, client, key, 1)
	copyApprovals(t, f.db, statetest.ID(1), n, `decision_status=NULL, decided_at=NULL, class='live', next_due_at=NULL`)
}

// sendAs submits id as client, past the HTTP layer.
func (f machineFixture) sendAs(e *ApprovalV2Engine, client string, id int) error {
	key := map[string]string{"client": clientKey, "laptop": laptopKey}[client]
	ctx := context.WithValue(context.Background(), machineCallerContextKey{}, machineCaller{Client: client, TokenSHA256: tokenSHA256(key)})
	_, err := e.Submit(ctx, client, "", approvalDraftAt(id, f.clock.Wall()))
	return err
}

// While one request of a client is at work, its others wait and those of another
// client don't.
func TestClientSubmitsInTurn(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	end, err := f.e.submitTurn(context.Background(), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sendAs(f.e, "client", 1); err != nil {
		t.Errorf("another client: %v", err)
	}
	start := time.Now()
	err = f.sendAs(f.e, "laptop", 2)
	if err == nil {
		mutationEffect(t, "client-submits-out-of-turn", "a second request got in")
	}
	requireApprovalCode(t, err, ap.CodeBusy)
	if waited := time.Since(start); waited < submitWait {
		t.Errorf("gave up after %v", waited)
	}
	end()
	if err := f.sendAs(f.e, "laptop", 2); err != nil {
		t.Errorf("sent again: %v", err)
	}
}

// A client with too many open requests is refused before its old requests lose
// their details for one that can't come in.
func TestOverLimitTakesNoRoom(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	f.openCopies(t, "laptop", laptopKey, maxOpenPerClient)
	f.e.config.MaxFullRows = 2
	requireApprovalCode(t, f.sendAs(f.e, "laptop", 2), ap.CodeQueueFull)
	if f.read(t, "laptop", 1).Record.Header.Shed {
		mutationEffect(t, "over-limit-takes-room", "the details of an old request are gone")
	}
}

// The limits hold when requests come in at once, through two servers on the same
// database.
func TestOpenLimitsUnderLoad(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		open    int
		copies  string // the client the open requests belong to
		clients []string
	}{
		"of one client": {maxOpenPerClient - 3, "laptop", []string{"laptop"}},
		"of all":        {maxOpen - 3, "", []string{"laptop", "client"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			f.openCopies(t, "laptop", laptopKey, tc.open)
			if tc.copies == "" {
				// Spread over clients that are not in this test.
				f.exec(t, `UPDATE approvals_v2 SET client_id='c' || (CAST(substr(request_id,6) AS INTEGER) % 20) WHERE request_id LIKE 'copy-%'`)
			}
			engines := []*ApprovalV2Engine{f.e, f.secondProcess(t).e}
			var wg sync.WaitGroup
			var mu sync.Mutex
			got := map[string]int{}
			for i := range 12 {
				wg.Go(func() {
					err := f.sendAs(engines[i%2], tc.clients[i/2%len(tc.clients)], 100+i)
					mu.Lock()
					defer mu.Unlock()
					got[fmt.Sprint(err)]++
				})
			}
			wg.Wait()
			full := fmt.Sprint(&ap.CodeError{Code: ap.CodeQueueFull})
			if len(got) != 2 || got["<nil>"] != 3 || got[full] != 9 {
				t.Errorf("answers %v, want 3 taken and 9 %q", got, full)
			}
		})
	}
}

// placeTaken runs take before the second transaction.
type placeTaken struct {
	ApprovalV2Store
	begun int
	take  func()
}

func (s *placeTaken) BeginV2(ctx context.Context) (*sql.Tx, error) {
	if s.begun++; s.begun == 2 {
		s.take()
	}
	return s.ApprovalV2Store.BeginV2(ctx)
}

// Another server can take the last place after the first look at the limits, so
// they count again where the request is stored.
func TestOpenLimitCountedOnEntry(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	f.openCopies(t, "laptop", laptopKey, maxOpenPerClient)
	f.exec(t, `UPDATE approvals_v2 SET client_id='client' WHERE request_id='copy-1'`)
	f.e.config.Store = &placeTaken{ApprovalV2Store: f.db, take: func() {
		f.exec(t, `UPDATE approvals_v2 SET client_id='laptop' WHERE request_id='copy-1'`)
	}}
	err := f.sendAs(f.e, "laptop", 2)
	if err == nil {
		mutationEffect(t, "open-limit-passed", "a request came in over the limit")
	}
	requireApprovalCode(t, err, ap.CodeQueueFull)
}

// Requests that can't lose their row or details yet are not tried one by one.
func TestRoomCandidates(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	ctx := context.Background()
	f.denied(t, "laptop", laptopKey, 1)
	h := f.read(t, "laptop", 1).Record.Header
	count := func(query string, args ...any) int {
		t.Helper()
		keys, err := f.e.approvalKeys(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		return len(keys)
	}
	at := h.SubmitNotAfter
	if got := count(ownRowsSQL, at.Unix()-1); got != 0 {
		t.Errorf("%d rows before their time", got)
	}
	if got := count(ownRowsSQL, at.Unix()); got != 1 {
		t.Errorf("%d rows at their time", got)
	}
	if got := count(ownDetailsSQL); got != 1 {
		t.Errorf("%d with details", got)
	}
	for _, set := range []string{"audited_complete=0", "class='live'"} {
		f.exec(t, `UPDATE approvals_v2 SET `+set)
		if rows, details := count(ownRowsSQL, at.Unix()), count(ownDetailsSQL); rows != 0 || details != 0 {
			t.Errorf("%s: %d rows and %d details", set, rows, details)
		}
		f.exec(t, `UPDATE approvals_v2 SET audited_complete=1, class='settled'`)
	}
	f.exec(t, `UPDATE approvals_v2 SET class='awaiting_report'`)
	if rows, details := count(ownRowsSQL, at.Unix()), count(ownDetailsSQL); rows != 0 || details != 1 {
		t.Errorf("awaiting report: %d rows and %d details", rows, details)
	}
}
