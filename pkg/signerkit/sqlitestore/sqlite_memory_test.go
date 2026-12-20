package sqlitestore

import (
	"context"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

func TestMemorySurvivesInterruptedQuery(t *testing.T) {
	t.Parallel()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Insert(ctx, &store.Request{
		RequestID: "r_keep",
		Status:    store.StatusPending,
		ClientID:  "c",
		Commands:  []byte(`[]`),
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	// Interrupt a non-tx query mid-execution so modernc.org/sqlite sets
	// sqlite3_interrupt, IsValid() returns false on return to the pool, and
	// database/sql closes and discards db.db's sole pooled connection.
	for attempt := 0; attempt < 20 && db.db.Stats().OpenConnections != 0; attempt++ {
		cctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			var count int
			done <- db.db.QueryRowContext(cctx, `WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT COUNT(*) FROM cnt`).Scan(&count)
		}()
		waitDeadline := time.Now().Add(5 * time.Second)
		for db.db.Stats().InUse == 0 && time.Now().Before(waitDeadline) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(5 * time.Millisecond)
		cancel()
		if err := <-done; err == nil {
			t.Fatal("expected recursive query to be interrupted by context cancel")
		}
	}
	if open := db.db.Stats().OpenConnections; open != 0 {
		t.Fatalf("expected interrupted pooled connection to be discarded (OpenConnections=0), got %d", open)
	}

	// The shared-cache keepAlive handle must preserve the schema and rows
	// across db.db discarding and reopening its connection.
	got, err := db.GetByID(ctx, "r_keep")
	if err != nil {
		t.Fatalf("GetByID after interrupted query failed (in-memory DB lost): %v", err)
	}
	if got.RequestID != "r_keep" {
		t.Fatalf("RequestID = %q; want r_keep", got.RequestID)
	}
}
