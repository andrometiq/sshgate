package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

type releaseStateFixture struct {
	Schema          string `json:"schema"`
	IntendedEnabled bool   `json:"intended_enabled"`
}

func loadIntendedLabelEnabled(t *testing.T) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "testdata", "kernel-label-release-state.json"))
	if err != nil {
		t.Fatalf("read kernel-label-release-state.json: %v", err)
	}
	var st releaseStateFixture
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("parse kernel-label-release-state.json: %v", err)
	}
	if st.Schema != "sshgate.kernel-label-release-state.v1" {
		t.Fatalf("unexpected release state schema %q", st.Schema)
	}
	return st.IntendedEnabled
}

// independentKernelPinnedDenyLabel is an independent oracle table (never calling
// confine.Label) returning the exact expected label string for a pinned net=deny
// kernel-jailed host before and after P7.1 activation.
func independentKernelPinnedDenyLabel(enabled bool) string {
	if enabled {
		return "read-only (kernel)"
	}
	return "kernel-jailed (read-only label not enabled in this build)"
}

// TestLabelSDKContract is the ONE reusable consumer contract suite run both
// before and after P7.1 activation (read-jail-p6-p7-plan.md §8, P6.2-1M).
// It covers all five tools (status, ping, list_servers, run, run_batch) across
// all four snapshot states (fresh, stale, missing, old-gate), deriving expected
// labels from tests/testdata/kernel-label-release-state.json rather than from
// production code.
func TestLabelSDKContract(t *testing.T) {
	t.Parallel()
	intendedEnabled := loadIntendedLabelEnabled(t)
	if intendedEnabled != confine.KernelLabelEnabled {
		t.Fatalf("release state mismatch: kernel-label-release-state.json intended_enabled=%t != confine.KernelLabelEnabled=%t",
			intendedEnabled, confine.KernelLabelEnabled)
	}
	wantPinnedDenyLabel := independentKernelPinnedDenyLabel(intendedEnabled)

	staleTS := "2026-12-18T08:00:00Z"
	nowTS := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	nowRFC := nowTS.Format(time.RFC3339)

	newFixture := func(t *testing.T, state string) (*Runner, *registry.Servers, *capFakeSSH) {
		t.Helper()
		entry := registry.Entry{
			Host:    "192.0.2.10",
			Port:    22,
			User:    "ops",
			AddedAt: time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC),
		}
		switch state {
		case "fresh":
			entry.HostCapability = &capability.Snapshot{
				Enforcement:      capability.EnforcementKernel,
				Pinned:           true,
				Net:              false,
				Label:            wantPinnedDenyLabel,
				LabelClauseUnmet: []string{},
				ProbedAt:         nowRFC,
			}
		case "stale":
			entry.HostCapability = &capability.Snapshot{
				Enforcement:      capability.EnforcementKernel,
				Pinned:           true,
				Net:              false,
				Label:            wantPinnedDenyLabel,
				LabelClauseUnmet: []string{},
				ProbedAt:         staleTS,
			}
		case "missing":
			// HostCapability intentionally nil.
		case "old-gate":
			// Simulates a pre-v0.2 gate with no SSHGATE_JAIL support (returns exit 77).
		}
		servers, _ := newCapTestServers(t, map[string]registry.Entry{"srv": entry})
		sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
			switch cmd {
			case "":
				return []byte("SSHGATE_OK\n"), nil, 0, nil
			case "SSHGATE_JAIL":
				switch state {
				case "fresh":
					b, _ := json.Marshal(map[string]any{
						"v": 1, "enforcement": "kernel", "pinned": true, "net": false,
						"label": wantPinnedDenyLabel, "unmet": []string{},
					})
					return b, nil, 0, nil
				case "stale":
					// Simulate failed refresh: must keep old timestamp and report failure!
					return nil, nil, -1, errors.New("ssh probe failed")
				case "missing":
					b, _ := json.Marshal(map[string]any{
						"v": 1, "enforcement": "kernel", "pinned": true, "net": false,
						"label": wantPinnedDenyLabel, "unmet": []string{},
					})
					return b, nil, 0, nil
				case "old-gate":
					return nil, []byte("gate: write commands require a SSHGATE_SIG prefix"), 77, nil
				}
			default:
				// Unsigned read command output.
				return []byte("read-ok\n"), nil, 0, nil
			}
			return nil, nil, 0, nil
		}}
		r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake, Clock: fixedClock{t: nowTS}}
		return r, servers, sshFake
	}

	states := []string{"fresh", "stale", "missing", "old-gate"}

	t.Run("status", func(t *testing.T) {
		for _, st := range states {
			st := st
			t.Run(st, func(t *testing.T) {
				r, servers, _ := newFixture(t, st)
				out, err := r.Status(context.Background(), StatusInput{})
				if err != nil {
					t.Fatalf("Status(%s): %v", st, err)
				}
				if len(out.Servers) != 1 {
					t.Fatalf("Status(%s) server count=%d", st, len(out.Servers))
				}
				got := out.Servers[0]
				persisted, _ := servers.Get("srv")
				switch st {
				case "fresh", "missing":
					if got.HostCapability.Label != wantPinnedDenyLabel || got.HostCapability.ProbedAt != nowRFC {
						t.Fatalf("Status(%s) HostCapability=%+v, want label=%q probed_at=%q", st, got.HostCapability, wantPinnedDenyLabel, nowRFC)
					}
					if persisted.HostCapability == nil || persisted.HostCapability.ProbedAt != nowRFC {
						t.Fatalf("Status(%s) did not persist refreshed snapshot: %+v", st, persisted.HostCapability)
					}
				case "stale":
					// Failed refresh must preserve old timestamp and report error!
					if persisted.HostCapability == nil || persisted.HostCapability.ProbedAt != staleTS {
						t.Fatalf("Status(stale) overwrote old timestamp on failed refresh: %+v", persisted.HostCapability)
					}
					if got.CapabilityError == "" && got.Error == "" {
						t.Fatalf("Status(stale) did not report refresh failure: %+v", got)
					}
				case "old-gate":
					if got.HostCapability.Label == "read-only (kernel)" {
						t.Fatalf("Status(old-gate) wrongly claimed read-only (kernel): %+v", got.HostCapability)
					}
				}
			})
		}
	})

	t.Run("ping", func(t *testing.T) {
		for _, st := range states {
			st := st
			t.Run(st, func(t *testing.T) {
				r, servers, _ := newFixture(t, st)
				out, err := r.Ping(context.Background(), PingInput{Alias: "srv"})
				if err != nil {
					t.Fatalf("Ping(%s): %v", st, err)
				}
				persisted, _ := servers.Get("srv")
				switch st {
				case "fresh", "missing":
					if out.HostCapability.Label != wantPinnedDenyLabel || out.HostCapability.ProbedAt != nowRFC {
						t.Fatalf("Ping(%s) HostCapability=%+v, want label=%q probed_at=%q", st, out.HostCapability, wantPinnedDenyLabel, nowRFC)
					}
				case "stale":
					if persisted.HostCapability == nil || persisted.HostCapability.ProbedAt != staleTS {
						t.Fatalf("Ping(stale) failed to retain old timestamp: %+v", persisted.HostCapability)
					}
					if out.CapabilityError == "" && out.Error == "" {
						t.Fatalf("Ping(stale) failed to report refresh error: %+v", out)
					}
				case "old-gate":
					if out.HostCapability.Label == "read-only (kernel)" {
						t.Fatalf("Ping(old-gate) wrongly claimed read-only (kernel): %+v", out.HostCapability)
					}
				}
			})
		}
	})

	t.Run("list_servers", func(t *testing.T) {
		for _, st := range states {
			st := st
			t.Run(st, func(t *testing.T) {
				r, _, _ := newFixture(t, st)
				out, err := r.ListServers(context.Background(), ListServersInput{})
				if err != nil {
					t.Fatalf("ListServers(%s): %v", st, err)
				}
				if len(out.Servers) != 1 {
					t.Fatalf("ListServers(%s) count=%d", st, len(out.Servers))
				}
				got := out.Servers[0]
				switch st {
				case "fresh":
					if got.HostCapability.Label != wantPinnedDenyLabel || got.HostCapability.ProbedAt != nowRFC {
						t.Fatalf("ListServers(fresh) HostCapability=%+v", got.HostCapability)
					}
				case "stale":
					if got.HostCapability.ProbedAt != staleTS {
						t.Fatalf("ListServers(stale) HostCapability=%+v, want stale ts %q", got.HostCapability, staleTS)
					}
				case "missing", "old-gate":
					// Never reconstruct a label from enforcement when snapshot is absent.
					if got.HostCapability.Label != "" && got.HostCapability.Label != "unknown" {
						t.Fatalf("ListServers(%s) reconstructed label %q from absent snapshot", st, got.HostCapability.Label)
					}
				}
			})
		}
	})

	t.Run("run", func(t *testing.T) {
		for _, st := range states {
			st := st
			t.Run(st, func(t *testing.T) {
				r, _, _ := newFixture(t, st)
				out, err := r.Run(context.Background(), RunInput{Alias: "srv", Command: "uname -a"})
				if err != nil {
					t.Fatalf("Run(%s): %v", st, err)
				}
				// Every read result MUST report Enforcement: "unknown" with HostCapability separate!
				if out.Enforcement != "unknown" {
					t.Fatalf("Run(%s) Enforcement=%q, want \"unknown\" (never present host snapshot as per-command enforcement)", st, out.Enforcement)
				}
				if st == "fresh" && (out.HostCapability == nil || out.HostCapability.Label != wantPinnedDenyLabel) {
					t.Fatalf("Run(fresh) HostCapability=%+v, want label %q", out.HostCapability, wantPinnedDenyLabel)
				}
				if st == "stale" && (out.HostCapability == nil || out.HostCapability.ProbedAt != staleTS) {
					t.Fatalf("Run(stale) HostCapability=%+v, want stale ts %q", out.HostCapability, staleTS)
				}
				if (st == "missing" || st == "old-gate") && out.HostCapability != nil && strings.Contains(out.HostCapability.Label, "read-only") {
					t.Fatalf("Run(%s) wrongly claimed read-only: %+v", st, out.HostCapability)
				}
			})
		}
	})

	t.Run("run_batch", func(t *testing.T) {
		for _, st := range states {
			st := st
			t.Run(st, func(t *testing.T) {
				r, _, _ := newFixture(t, st)
				out, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "srv", Commands: []string{"uname -a", "id"}})
				if err != nil {
					t.Fatalf("RunBatch(%s): %v", st, err)
				}
				if len(out.Results) != 2 {
					t.Fatalf("RunBatch(%s) results=%d, want 2", st, len(out.Results))
				}
				for i, step := range out.Results {
					if step.Enforcement != "unknown" {
						t.Fatalf("RunBatch(%s) step[%d] Enforcement=%q, want \"unknown\"", st, i, step.Enforcement)
					}
					if st == "fresh" && (step.HostCapability == nil || step.HostCapability.Label != wantPinnedDenyLabel) {
						t.Fatalf("RunBatch(fresh) step[%d] HostCapability=%+v, want label %q", i, step.HostCapability, wantPinnedDenyLabel)
					}
					if st == "stale" && (step.HostCapability == nil || step.HostCapability.ProbedAt != staleTS) {
						t.Fatalf("RunBatch(stale) step[%d] HostCapability=%+v, want stale ts %q", i, step.HostCapability, staleTS)
					}
				}
			})
		}
	})
}
