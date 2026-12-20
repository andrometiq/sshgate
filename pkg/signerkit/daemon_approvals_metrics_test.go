package signerkit

import (
	"context"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestApprovalRuntimeMetricsStorageUncertainAndReopenAttempts(t *testing.T) {
	t.Parallel()
	h := newRecoveryHarness(t, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.runtime.Run(ctx) }()
	t.Cleanup(func() {
		select {
		case <-h.finishBuild:
		default:
			close(h.finishBuild)
		}
		cancel()
		_ = h.runtime.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runtime.Run did not exit")
		}
	})

	// Initial healthy state: no reopen attempts, storage not uncertain, queue metrics present.
	m := h.runtime.Metrics()
	if m.StorageUncertain || m.ReopenAttempts != 0 || m.Queue == nil {
		t.Fatalf("initial runtime metrics = %+v; want uncertain=false reopens=0 queue!=nil", m)
	}

	// Trigger an uncertain storage commit: generation 1 stops and enters recovery.
	h.store.Arm(false)
	eng, err := h.runtime.Current()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Submit(ctx, st.PrincipalA, st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("true", 60))); err == nil {
		t.Fatal("expected storage_uncertain submit error")
	}

	// First recovery backoff fires; generation 2 intentionally fails NewEngine.
	select {
	case <-h.waits:
	case <-time.After(5 * time.Second):
		t.Fatal("expected first recovery wait")
	}
	m = h.runtime.Metrics()
	if !m.StorageUncertain || m.ReopenAttempts != 0 || m.Queue != nil {
		t.Fatalf("during storage_uncertain wait: metrics = %+v; want uncertain=true reopens=0 queue=nil", m)
	}

	// Let generation 2 attempt reopen and fail construction.
	h.advance <- struct{}{}
	select {
	case <-h.rebuilding:
	case <-time.After(5 * time.Second):
		t.Fatal("expected generation 2 rebuild start")
	}
	close(h.finishBuild)
	select {
	case <-h.waits:
	case <-time.After(5 * time.Second):
		t.Fatal("expected second recovery wait after failed generation 2")
	}
	m = h.runtime.Metrics()
	if !m.StorageUncertain || m.ReopenAttempts != 1 || m.Queue != nil {
		t.Fatalf("after failed reopen: metrics = %+v; want uncertain=true reopens=1 queue=nil", m)
	}

	// Let generation 3 succeed: storage recovers and queue metrics return.
	h.advance <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m = h.runtime.Metrics()
		if !m.StorageUncertain && m.Queue != nil && m.ReopenAttempts == 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("after recovery: metrics = %+v; want uncertain=false reopens=2 queue!=nil", h.runtime.Metrics())
}
