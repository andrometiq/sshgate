package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

const lockoutRefill = 8640 * time.Second

var (
	lockoutBucket = store.TOTPBucket{Size: 10, Refill: lockoutRefill}
	lockoutT0     = time.Unix(1_800_000_000, 0).UTC()
)

// lockoutDB opens a store with one enrolled account per name: ID "id-<name>",
// secret "secret-<name>".
func lockoutDB(t *testing.T, path string, names ...string) *DB {
	t.Helper()
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, name := range names {
		if err := database.CreateUser(context.Background(), &store.User{ID: "id-" + name, Username: name, Role: "operator"}); err != nil {
			t.Fatal(err)
		}
		if err := database.SetTOTP(context.Background(), "id-"+name, "secret-"+name); err != nil {
			t.Fatal(err)
		}
	}
	return database
}

func lockoutAttempt(database *DB, name string, class store.TOTPClass, step int64, now time.Time) (store.TOTPAttempt, error) {
	return database.AttemptTOTP(context.Background(), "id-"+name, class, "secret-"+name, step, now, lockoutBucket)
}

func mustAttempt(t *testing.T, database *DB, name string, class store.TOTPClass, step int64, now time.Time) store.TOTPAttempt {
	t.Helper()
	got, err := lockoutAttempt(database, name, class, step, now)
	if err != nil {
		t.Fatalf("attempt %s/%s step %d at %s: %v", name, class, step, now, err)
	}
	return got
}

func totpStep(now time.Time) int64 { return now.Unix() / 30 }

func lockoutRow(t *testing.T, database *DB, name string, class store.TOTPClass) (fullAt, seenAt int64, found bool) {
	t.Helper()
	err := database.db.QueryRow(`SELECT full_at, seen_at FROM totp_lockout WHERE user_id = ? AND class = ?`,
		"id-"+name, string(class)).Scan(&fullAt, &seenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return fullAt, seenAt, true
}

func lastStep(t *testing.T, database *DB, name string) (int64, bool) {
	t.Helper()
	var step int64
	err := database.db.QueryRow(`SELECT last_step FROM totp_replay WHERE user_id = ?`, "id-"+name).Scan(&step)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return step, true
}

// emptyBucket spends all ten tries at now and checks the tenth starts the lock.
func emptyBucket(t *testing.T, database *DB, name string, class store.TOTPClass, now time.Time) {
	t.Helper()
	for range 10 {
		mustAttempt(t, database, name, class, -1, now)
	}
	if got := mustAttempt(t, database, name, class, -1, now); got.Outcome != store.TOTPLocked {
		t.Fatalf("%s/%s not locked after ten wrong codes: %+v", name, class, got)
	}
}

func TestTOTPBucketBound(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice")
	for i := 1; i <= 9; i++ {
		got := mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0)
		if got.Outcome != store.TOTPCounted {
			t.Logf("wrong code %d: %+v", i, got)
			t.Fatal("MUTATION-EFFECT bucket-boundary")
		}
		if got.TriesLeft != 10-i {
			t.Logf("wrong code %d: %+v", i, got)
			t.Fatal("MUTATION-EFFECT bucket-uncounted")
		}
	}
	got := mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0)
	if got.Outcome != store.TOTPLocked || !got.Started {
		t.Logf("tenth wrong code: %+v", got)
		t.Fatal("MUTATION-EFFECT bucket-no-lock")
	}
	if !got.Until.Equal(lockoutT0.Add(lockoutRefill)) {
		t.Logf("tenth wrong code: %+v", got)
		t.Fatal("MUTATION-EFFECT bucket-refill")
	}
	// The eleventh is refused, right code included, and spends nothing.
	for _, step := range []int64{-1, totpStep(lockoutT0)} {
		got = mustAttempt(t, database, "alice", store.TOTPClassSignIn, step, lockoutT0)
		if got.Outcome != store.TOTPLocked || got.Started || !got.Until.Equal(lockoutT0.Add(lockoutRefill)) {
			t.Logf("attempt on an empty bucket, step %d: %+v", step, got)
			t.Fatal("MUTATION-EFFECT bucket-no-lock")
		}
	}
	if _, found := lastStep(t, database, "alice"); found {
		t.Fatal("a right code on an empty bucket was consumed")
	}
	// One second before the interval: still refused. At the interval: one try.
	if got = mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0.Add(lockoutRefill-time.Second)); got.Outcome != store.TOTPLocked || got.Started {
		t.Logf("at +2.4 h - 1 s: %+v", got)
		t.Fatal("MUTATION-EFFECT bucket-refill")
	}
	got = mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0.Add(lockoutRefill))
	if got.Outcome != store.TOTPLocked || !got.Started || !got.Until.Equal(lockoutT0.Add(2*lockoutRefill)) {
		t.Logf("at +2.4 h: %+v", got)
		t.Fatal("MUTATION-EFFECT bucket-refill")
	}
	// One wrong code a minute for a day counts exactly 10 + 24 h / 2.4 h.
	counted := 0
	for at := lockoutT0; !at.After(lockoutT0.Add(24 * time.Hour)); at = at.Add(time.Minute) {
		got := mustAttempt(t, database, "alice", store.TOTPClassSession, -1, at)
		if got.Outcome == store.TOTPCounted || got.Started {
			counted++
		}
	}
	if counted != 20 {
		t.Logf("counted %d wrong codes in 24 h", counted)
		t.Fatal("MUTATION-EFFECT bucket-bound")
	}
}

func TestTOTPBucketClassesSeparate(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice", "bob")
	for _, test := range []struct {
		name          string
		locked, other store.TOTPClass
	}{
		{name: "alice", locked: store.TOTPClassSignIn, other: store.TOTPClassSession},
		{name: "bob", locked: store.TOTPClassSession, other: store.TOTPClassSignIn},
	} {
		emptyBucket(t, database, test.name, test.locked, lockoutT0)
		got := mustAttempt(t, database, test.name, test.other, -1, lockoutT0)
		if got.Outcome != store.TOTPCounted || got.TriesLeft != 9 {
			t.Logf("%s: %s after an empty %s: %+v", test.name, test.other, test.locked, got)
			t.Fatal("MUTATION-EFFECT class-shared")
		}
		if got = mustAttempt(t, database, test.name, test.other, totpStep(lockoutT0), lockoutT0); got.Outcome != store.TOTPAccepted {
			t.Fatalf("%s: right %s code with an empty %s: %+v", test.name, test.other, test.locked, got)
		}
	}
}

func TestAttemptTOTPConcurrentExact(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, filepath.Join(t.TempDir(), "state.db"), "alice", "bob")
	// Opening a connection takes longer than a read: have one for each of the 64
	// attempts and the holder below.
	database.db.SetMaxIdleConns(65)
	connections := make([]*sql.Conn, 65)
	for i := range connections {
		var err error
		if connections[i], err = database.db.Conn(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, connection := range connections {
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
	}
	race := func(name string, classes []store.TOTPClass, step int64) map[string]int {
		t.Helper()
		var (
			group    sync.WaitGroup
			mutex    sync.Mutex
			outcomes = map[string]int{}
			start    = make(chan struct{})
		)
		for _, class := range classes {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				got, err := lockoutAttempt(database, name, class, step, lockoutT0)
				key := fmt.Sprint(got.Outcome, got.Started)
				if err != nil {
					key = "error: " + err.Error()
				}
				mutex.Lock()
				outcomes[key]++
				mutex.Unlock()
			}()
		}
		// Hold the write lock until every attempt has read the bucket and waits
		// for that lock. Otherwise a late attempt is refused by its first read,
		// and the check under the lock is not tested.
		holder, err := database.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		close(start)
		for deadline := time.Now().Add(2 * time.Second); database.db.Stats().InUse <= len(classes) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond) // for the reads that are still running
		if err := holder.Rollback(); err != nil {
			t.Error(err)
		}
		group.Wait()
		return outcomes
	}
	repeat := func(class store.TOTPClass, n int) []store.TOTPClass {
		out := make([]store.TOTPClass, n)
		for i := range out {
			out[i] = class
		}
		return out
	}
	locked := fmt.Sprint(store.TOTPLocked, false)
	outcomes := race("alice", repeat(store.TOTPClassSignIn, 64), -1)
	if outcomes[fmt.Sprint(store.TOTPCounted, false)] != 9 || outcomes[fmt.Sprint(store.TOTPLocked, true)] != 1 || outcomes[locked] != 54 {
		t.Logf("64 concurrent wrong codes: %v", outcomes)
		t.Fatal("MUTATION-EFFECT atomic-count")
	}
	if fullAt, _, _ := lockoutRow(t, database, "alice", store.TOTPClassSignIn); fullAt != lockoutT0.Add(10*lockoutRefill).Unix() {
		t.Logf("full_at %d after the race", fullAt)
		t.Fatal("MUTATION-EFFECT atomic-count")
	}
	accepted := fmt.Sprint(store.TOTPAccepted, false)
	replay := fmt.Sprint(store.TOTPReplay, false)
	if outcomes = race("alice", repeat(store.TOTPClassSession, 64), totpStep(lockoutT0)); outcomes[accepted] != 1 || outcomes[replay] != 63 {
		t.Fatalf("64 concurrent right codes: %v", outcomes)
	}
	// One right step sent to both full classes at once is accepted once in all.
	mixed := append(repeat(store.TOTPClassSession, 32), repeat(store.TOTPClassSignIn, 32)...)
	if outcomes = race("bob", mixed, totpStep(lockoutT0)); outcomes[accepted] != 1 || outcomes[replay] != 63 {
		t.Fatalf("one right step across classes: %v", outcomes)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, _, found := lockoutRow(t, database, name, store.TOTPClassSession); found {
			t.Fatalf("right codes wrote %s's session bucket", name)
		}
	}
}

func TestAttemptTOTPRollsBackTogether(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	database := lockoutDB(t, path, "alice", "bob")
	ctx := context.Background()

	// A fault after the consume statement: a clock step back is due, so the
	// right code's transaction also stores the shifted bucket, and that write
	// fails. Neither the consume nor the bucket may survive.
	future := lockoutT0.Add(24 * time.Hour)
	mustAttempt(t, database, "alice", store.TOTPClassSession, -1, future)
	wantFull, wantSeen, _ := lockoutRow(t, database, "alice", store.TOTPClassSession)
	if _, err := database.db.Exec(`
		CREATE TRIGGER test_fault_bucket_update BEFORE UPDATE ON totp_lockout
		BEGIN SELECT RAISE(ABORT, 'injected bucket fault'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := lockoutAttempt(database, "alice", store.TOTPClassSession, totpStep(lockoutT0), lockoutT0); err == nil {
		t.Fatal("attempt succeeded despite the bucket fault")
	}
	if step, found := lastStep(t, database, "alice"); found {
		t.Logf("last_step %d stored by a rolled-back attempt", step)
		t.Fatal("MUTATION-EFFECT attempt-split")
	}
	if fullAt, seenAt, _ := lockoutRow(t, database, "alice", store.TOTPClassSession); fullAt != wantFull || seenAt != wantSeen {
		t.Fatalf("bucket changed by a rolled-back attempt: (%d,%d), want (%d,%d)", fullAt, seenAt, wantFull, wantSeen)
	}

	// A fault at COMMIT (a deferred foreign key): nothing lands, and the error
	// carries no driver code, so no caller can read it as a busy that spent
	// nothing.
	for _, statement := range []string{
		`CREATE TABLE test_fault_parent (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE test_fault_child (id INTEGER REFERENCES test_fault_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE TRIGGER test_fault_replay_commit AFTER INSERT ON totp_replay BEGIN INSERT INTO test_fault_child VALUES (1); END`,
		`CREATE TRIGGER test_fault_bucket_commit AFTER INSERT ON totp_lockout BEGIN INSERT INTO test_fault_child VALUES (1); END`,
	} {
		if _, err := database.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []int64{totpStep(lockoutT0), -1} {
		_, err := lockoutAttempt(database, "bob", store.TOTPClassSignIn, step, lockoutT0)
		if err == nil {
			t.Fatalf("step %d: attempt succeeded despite the commit fault", step)
		}
		var coded interface{ Code() int }
		if errors.As(err, &coded) {
			t.Logf("step %d: commit error keeps driver code %d: %v", step, coded.Code(), err)
			t.Fatal("MUTATION-EFFECT commit-code-kept")
		}
	}
	if _, found := lastStep(t, database, "bob"); found {
		t.Fatal("a failed commit stored last_step")
	}
	if _, _, found := lockoutRow(t, database, "bob", store.TOTPClassSignIn); found {
		t.Fatal("a failed commit stored the bucket")
	}

	// A busy BEGIN keeps its busy code and writes nothing.
	holder := holdWriteLock(t, path)
	var group sync.WaitGroup
	errs := make([]error, 2)
	for i, step := range []int64{totpStep(lockoutT0) + 1, -1} {
		group.Add(1)
		go func() {
			defer group.Done()
			_, errs[i] = database.AttemptTOTP(ctx, "id-alice", store.TOTPClassSignIn, "secret-alice", step, lockoutT0, lockoutBucket)
		}()
	}
	group.Wait()
	_ = holder.Rollback()
	for i, err := range errs {
		var coded interface{ Code() int }
		if !errors.As(err, &coded) || coded.Code()&0xff != 5 {
			t.Logf("attempt %d under a held write lock: %v", i, err)
			t.Fatal("MUTATION-EFFECT begin-busy-lost")
		}
	}
	if _, found := lastStep(t, database, "alice"); found {
		t.Fatal("a busy BEGIN consumed a step")
	}
	if _, _, found := lockoutRow(t, database, "alice", store.TOTPClassSignIn); found {
		t.Fatal("a busy BEGIN counted a wrong code")
	}
}

// holdWriteLock takes the database's write lock on a second handle until the
// returned transaction ends.
func holdWriteLock(t *testing.T, path string) *sql.Tx {
	t.Helper()
	raw, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_txlock=immediate&_pragma=busy_timeout(5000)", path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	holder, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Rollback() })
	return holder
}

// lockoutModel is an independent token count of one bucket: tokens left, and
// the moment the next one returns is anchor + refill.
type lockoutModel struct {
	tokens int
	anchor int64
}

func (m *lockoutModel) at(now int64) {
	refill := int64(lockoutRefill / time.Second)
	if m.tokens < 10 {
		gained := (now - m.anchor) / refill
		m.tokens = min(10, m.tokens+int(gained))
		m.anchor += gained * refill
	}
}

func TestAttemptTOTPInterleavingProperty(t *testing.T) {
	t.Parallel()
	refill := int64(lockoutRefill / time.Second)
	for seed := int64(1); seed <= 6; seed++ {
		random := rand.New(rand.NewSource(seed))
		database := lockoutDB(t, ":memory:", "alice")
		models := map[store.TOTPClass]*lockoutModel{
			store.TOTPClassSignIn:  {tokens: 10},
			store.TOTPClassSession: {tokens: 10},
		}
		counted := map[store.TOTPClass]int{}
		accepted := map[int64]bool{}
		last := int64(-1)
		now := lockoutT0.Unix()
		for op := range 300 {
			class := store.TOTPClassSignIn
			if random.Intn(2) == 0 {
				class = store.TOTPClassSession
			}
			model := models[class]
			switch r := random.Intn(10); {
			case r < 4:
			case r < 7:
				now += random.Int63n(120) + 1
			case r < 9:
				now += random.Int63n(3 * refill)
			default:
				// Land exactly on the moment this bucket's next try returns.
				if model.at(now); model.tokens < 10 {
					now = model.anchor + refill
				}
			}
			kind := random.Intn(4)
			step := int64(-1)
			switch {
			case kind == 1:
				step = now/30 + random.Int63n(3) - 1
			case kind >= 2 && last >= 0:
				step = last - random.Int63n(3)
			}
			model.at(now)
			var want store.TOTPAttempt
			switch {
			case model.tokens == 0:
				want = store.TOTPAttempt{Outcome: store.TOTPLocked, Until: time.Unix(model.anchor+refill, 0).UTC()}
			case step >= 0 && step > last:
				want = store.TOTPAttempt{Outcome: store.TOTPAccepted}
				last = step
			case step >= 0:
				want = store.TOTPAttempt{Outcome: store.TOTPReplay}
			default:
				if model.tokens == 10 {
					model.anchor = now
				}
				model.tokens--
				counted[class]++
				want = store.TOTPAttempt{Outcome: store.TOTPCounted, TriesLeft: model.tokens}
				if model.tokens == 0 {
					want = store.TOTPAttempt{Outcome: store.TOTPLocked, Until: time.Unix(model.anchor+refill, 0).UTC(), Started: true}
				}
			}
			got := mustAttempt(t, database, "alice", class, step, time.Unix(now, 0))
			// Read the stored bucket after every attempt, so a try spent by a
			// right or replayed code shows at that attempt, not later.
			fullAt, _, found := lockoutRow(t, database, "alice", class)
			stored := 10
			if found && fullAt > now {
				stored = 10 - int((fullAt-now+refill-1)/refill)
			}
			if got != want || stored != model.tokens {
				t.Logf("seed %d op %d at %d %s step %d (last %d): got %+v, want %+v; stored tries %d, model %d",
					seed, op, now, class, step, last, got, want, stored, model.tokens)
				switch want.Outcome {
				case store.TOTPAccepted:
					t.Fatal("MUTATION-EFFECT match-counted")
				case store.TOTPReplay:
					t.Fatal("MUTATION-EFFECT replay-counted")
				default:
					t.Fatal("bucket diverged from the model on a wrong or refused code")
				}
			}
			if got.Outcome == store.TOTPAccepted {
				if accepted[step] {
					t.Fatalf("seed %d: step %d accepted twice", seed, step)
				}
				accepted[step] = true
			}
		}
		span := now - lockoutT0.Unix()
		for class, n := range counted {
			if int64(n) > 10+span/refill {
				t.Fatalf("seed %d %s: %d counted over %d s", seed, class, n, span)
			}
		}
	}
}

func TestTOTPBucketClockStepBack(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice", "bob")
	ahead := lockoutT0.Add(30 * 24 * time.Hour)

	// An empty bucket written 30 days ahead, then the clock steps back.
	emptyBucket(t, database, "alice", store.TOTPClassSignIn, ahead)
	got := mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0)
	if got.Outcome != store.TOTPLocked || got.Started {
		t.Fatalf("after the step back: %+v", got)
	}
	if !got.Until.Equal(lockoutT0.Add(lockoutRefill)) {
		t.Logf("after the step back: %+v", got)
		t.Fatal("MUTATION-EFFECT clock-shift-missing")
	}
	if fullAt, seenAt, _ := lockoutRow(t, database, "alice", store.TOTPClassSignIn); fullAt != lockoutT0.Add(10*lockoutRefill).Unix() || seenAt != lockoutT0.Unix() {
		t.Logf("stored (%d,%d) after the step back", fullAt, seenAt)
		t.Fatal("MUTATION-EFFECT clamp-not-persisted")
	}
	if got = mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0.Add(lockoutRefill-time.Second)); got.Outcome != store.TOTPLocked || got.Started {
		t.Fatalf("refill before its interval after the step back: %+v", got)
	}
	if got = mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0.Add(lockoutRefill+time.Second)); !got.Started {
		t.Logf("at +2.4 h + 1 s: %+v", got)
		t.Fatal("MUTATION-EFFECT clamp-not-persisted")
	}

	// A step back with tries left keeps the tries of the last write.
	for range 3 {
		mustAttempt(t, database, "bob", store.TOTPClassSession, -1, ahead)
	}
	if got = mustAttempt(t, database, "bob", store.TOTPClassSession, -1, lockoutT0); got.Outcome != store.TOTPCounted || got.TriesLeft != 6 {
		t.Logf("after a step back with seven tries left: %+v", got)
		t.Fatal("MUTATION-EFFECT clock-shift-missing")
	}
	if got = mustAttempt(t, database, "bob", store.TOTPClassSession, totpStep(lockoutT0), lockoutT0); got.Outcome != store.TOTPAccepted {
		t.Fatalf("right code after the step back: %+v", got)
	}
}

// Two attempts read now before waiting for the write lock; when the later one
// commits first, the earlier must not look like a clock step back and earn the
// gap as refill.
func TestTOTPBucketRacingAttemptIsNotAStepBack(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice", "bob")
	early, late := lockoutT0, lockoutT0.Add(3*time.Second)
	for _, name := range []string{"alice", "bob"} {
		for range 2 {
			mustAttempt(t, database, name, store.TOTPClassSignIn, -1, early.Add(-100*time.Second))
		}
	}
	mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, early)
	mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, late)
	mustAttempt(t, database, "bob", store.TOTPClassSignIn, -1, late)
	got := mustAttempt(t, database, "bob", store.TOTPClassSignIn, -1, early)
	inOrderFull, inOrderSeen, _ := lockoutRow(t, database, "alice", store.TOTPClassSignIn)
	reverseFull, reverseSeen, _ := lockoutRow(t, database, "bob", store.TOTPClassSignIn)
	if reverseFull != inOrderFull || reverseSeen != inOrderSeen || got.TriesLeft != 6 {
		t.Logf("in order (%d,%d), reverse (%d,%d), %+v", inOrderFull, inOrderSeen, reverseFull, reverseSeen, got)
		t.Fatal("MUTATION-EFFECT race-shift")
	}
}

func TestTOTPBucketSurvivesReopen(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	database := lockoutDB(t, path, "alice")
	for range 10 {
		mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if got := mustAttempt(t, reopened, "alice", store.TOTPClassSignIn, totpStep(lockoutT0), lockoutT0); got.Outcome != store.TOTPLocked {
		t.Logf("right code after reopen: %+v", got)
		t.Fatal("MUTATION-EFFECT durable-lock")
	}
	later := lockoutT0.Add(lockoutRefill)
	if got := mustAttempt(t, reopened, "alice", store.TOTPClassSignIn, totpStep(later), later); got.Outcome != store.TOTPAccepted {
		t.Fatalf("right code after the interval: %+v", got)
	}
}

func TestLockedRefusalTakesNoWriteLock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	database := lockoutDB(t, path, "alice")
	emptyBucket(t, database, "alice", store.TOTPClassSignIn, lockoutT0)
	holder := holdWriteLock(t, path)
	defer func() { _ = holder.Rollback() }()
	started := time.Now()
	got, err := lockoutAttempt(database, "alice", store.TOTPClassSignIn, -1, lockoutT0)
	if elapsed := time.Since(started); err != nil || got.Outcome != store.TOTPLocked || elapsed > 3*time.Second {
		t.Logf("refusal under a held write lock: %+v, %v after %s", got, err, elapsed)
		t.Fatal("MUTATION-EFFECT locked-takes-lock")
	}
}

func TestClearTOTPLockoutOneAccount(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	database := lockoutDB(t, path, "alice", "bob", "carol")
	ctx := context.Background()
	emptyBucket(t, database, "alice", store.TOTPClassSignIn, lockoutT0)
	mustAttempt(t, database, "alice", store.TOTPClassSession, -1, lockoutT0)
	emptyBucket(t, database, "bob", store.TOTPClassSignIn, lockoutT0)

	cleared, err := database.ClearTOTPLockout(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := mustAttempt(t, database, "bob", store.TOTPClassSignIn, -1, lockoutT0); got.Outcome != store.TOTPLocked {
		t.Logf("bob after clearing alice (%d rows): %+v", cleared, got)
		t.Fatal("MUTATION-EFFECT clear-all-rows")
	}
	if cleared != 2 {
		t.Fatalf("clearing alice removed %d rows, want 2", cleared)
	}
	if got := mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0); got.Outcome != store.TOTPCounted || got.TriesLeft != 9 {
		t.Fatalf("alice after the clear: %+v", got)
	}
	if cleared, err = database.ClearTOTPLockout(ctx, "nobody"); !errors.Is(err, store.ErrNotFound) || cleared != 0 {
		t.Fatalf("clear an unknown name: %d, %v", cleared, err)
	}

	// A clear that lands between an attempt's plain read and its transaction:
	// the attempt counts against the cleared, full bucket.
	for range 9 {
		mustAttempt(t, database, "carol", store.TOTPClassSignIn, -1, lockoutT0)
	}
	holder := holdWriteLock(t, path)
	type answer struct {
		got store.TOTPAttempt
		err error
	}
	done := make(chan answer, 1)
	go func() {
		got, err := lockoutAttempt(database, "carol", store.TOTPClassSignIn, -1, lockoutT0)
		done <- answer{got, err}
	}()
	time.Sleep(300 * time.Millisecond) // the attempt has read one try left and waits for the lock
	if _, err := holder.Exec(`DELETE FROM totp_lockout WHERE user_id = (SELECT id FROM users WHERE username = 'carol')`); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	if result := <-done; result.err != nil || result.got.Outcome != store.TOTPCounted || result.got.TriesLeft != 9 {
		t.Logf("attempt across a clear: %+v, %v", result.got, result.err)
		t.Fatal("MUTATION-EFFECT attempt-stale-read")
	}

	// A database not yet migrated to version 9 answers in plain words.
	if _, err := database.db.Exec(migration9WayBack); err != nil {
		t.Fatal(err)
	}
	if _, err = database.ClearTOTPLockout(ctx, "alice"); err == nil || strings.Contains(err.Error(), "no such table") || !strings.Contains(err.Error(), "predates TOTP lockout") {
		t.Fatalf("clear on a version-8 database: %v", err)
	}
}

// The slack is 15 s, two busy-timeout waits and scheduling: a seen_at up to
// 15 s ahead is a racing attempt, judged at seen_at; 16 s ahead is a clock
// step back, and the row moves back to now.
func TestTOTPBucketSlackBoundary(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice", "bob")
	for _, tc := range []struct {
		name   string
		ahead  time.Duration
		seen   time.Time
		marker string
	}{
		{"alice", 15 * time.Second, lockoutT0.Add(15 * time.Second), "slack-boundary"},
		{"bob", 16 * time.Second, lockoutT0, "slack-too-wide"},
	} {
		mustAttempt(t, database, tc.name, store.TOTPClassSignIn, -1, lockoutT0.Add(tc.ahead))
		mustAttempt(t, database, tc.name, store.TOTPClassSignIn, -1, lockoutT0)
		if _, seenAt, _ := lockoutRow(t, database, tc.name, store.TOTPClassSignIn); seenAt != tc.seen.Unix() {
			t.Logf("%s ahead: seen_at %d, want %d", tc.ahead, seenAt, tc.seen.Unix())
			t.Fatal("MUTATION-EFFECT " + tc.marker)
		}
	}
}

// A database from a newer schema is not written to: this binary would refuse
// to serve it, and a later migration may change what a lock row means.
func TestClearTOTPLockoutRefusesNewerSchema(t *testing.T) {
	t.Parallel()
	database := lockoutDB(t, ":memory:", "alice")
	emptyBucket(t, database, "alice", store.TOTPClassSignIn, lockoutT0)
	if _, err := database.db.Exec(`INSERT INTO schema_migrations(version,name,applied_at) SELECT max(version)+1,'future',1 FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	cleared, err := database.ClearTOTPLockout(context.Background(), "alice")
	if _, _, found := lockoutRow(t, database, "alice", store.TOTPClassSignIn); err == nil || cleared != 0 || !found {
		t.Logf("clear on a newer schema: %d rows, %v", cleared, err)
		t.Fatal("MUTATION-EFFECT clear-newer-schema")
	}
	if !strings.Contains(err.Error(), "does not know the database's schema") || !strings.Contains(err.Error(), fmt.Sprintf("unsupported version %d", len(migrations)+1)) {
		t.Fatalf("clear on a newer schema: %v", err)
	}
}
