package signerkit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"go.uber.org/goleak"
)

// Gap ruling #29: the runtime owns the snapshots across generations, and
// publishing a new generation invalidates every one of them.
func TestApprovalRuntimeNewGenerationInvalidatesSnapshots(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) }) // runs after startRuntime closes the runtime
	store := &runtimeStore{}
	r, err := NewApprovalRuntime(runtimeConfig(t, store))
	if err != nil {
		t.Fatal(err)
	}
	waits := make(chan time.Duration, 1)
	release := make(chan struct{})
	r.wait = func(ctx context.Context, delay time.Duration) bool {
		waits <- delay
		select {
		case <-release:
			return true
		case <-ctx.Done():
			return false
		}
	}
	old, err := r.Current()
	if err != nil {
		t.Fatal(err)
	}
	startRuntime(t, r)
	submit := func(e *lifecycle.Engine, id int) error {
		_, err := e.Submit(context.Background(), st.PrincipalA, st.JobDraft(st.ID(id), ap.CoordinatorExecutor, time.Now().UTC(), st.Write("w", 60)))
		return err
	}
	for id := 1; id <= 2; id++ {
		if err := submit(old, id); err != nil {
			t.Fatal(err)
		}
	}
	snapshots := r.Snapshots()
	recovering, err := snapshots.DenyAll(old, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	invalidated, err := snapshots.DenyAll(old, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}

	store.fail.Store(true)
	runtimeCode(t, submit(old, 3), ap.CodeStorageUncertain)
	runtimeReceive(t, waits)
	// Stopped but not yet replaced: nothing runs on any other generation.
	results, err := snapshots.Confirm(st.Admin, recovering.ID, recovering.Challenge)
	if err != nil || len(results) != 2 {
		t.Fatalf("confirm while recovering: %+v %v", results, err)
	}
	for _, result := range results {
		if result.Outcome != lifecycle.ItemNotAttempted || result.Reason != lifecycle.ItemRecovering {
			t.Fatalf("item while recovering: %+v", result)
		}
	}

	close(release)
	deadline := time.After(5 * time.Second)
	for r.Status() != nil {
		select {
		case <-deadline:
			t.Fatal("did not recover")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	current, err := r.Current()
	if err != nil || current == old {
		t.Fatalf("publication: %v", err)
	}
	if r.Snapshots() != snapshots {
		t.Fatal("snapshot owner replaced with the generation")
	}
	if _, err := snapshots.Confirm(st.Admin, invalidated.ID, invalidated.Challenge); !errors.Is(err, lifecycle.ErrSnapshotExpired) {
		t.Fatalf("confirm after a new generation: %v", err)
	}
	pending, err := current.Pending()
	if err != nil || len(pending) != 2 {
		t.Fatalf("records after the refused confirm: %d %v", len(pending), err)
	}

	fresh, err := snapshots.DenyAll(current, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	results, err = snapshots.Confirm(st.Admin, fresh.ID, fresh.Challenge)
	if err != nil || len(results) != 2 || results[0].Outcome != lifecycle.ItemCanceled || results[1].Outcome != lifecycle.ItemCanceled {
		t.Fatalf("confirm on the new generation: %+v %v", results, err)
	}
}
