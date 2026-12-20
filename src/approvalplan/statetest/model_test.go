package statetest

import (
	"fmt"
	"os"
	"strconv"
	"testing"
)

// TestModel drives random schedules through the pure core with crash
// injection and checks SA-11's properties after every commit and at
// quiescence. STATETEST_SEEDS widens the sweep.
func TestModel(t *testing.T) {
	t.Parallel()
	seeds := 25
	if n, err := strconv.Atoi(os.Getenv("STATETEST_SEEDS")); err == nil {
		seeds = n
	}
	if seeds < 1 {
		t.Fatal("STATETEST_SEEDS must be positive")
	}
	for seed := range uint64(seeds) {
		t.Run(fmt.Sprintf("seed_%02d", seed), func(t *testing.T) {
			t.Parallel()
			m := NewModel(seed)
			if err := m.Run(250); err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
		})
	}
}
