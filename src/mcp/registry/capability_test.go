package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
)

func sampleSnap(enforcement string, net bool, ts string, unmet ...string) *capability.Snapshot {
	if unmet == nil {
		unmet = []string{}
	}
	return &capability.Snapshot{
		Enforcement:      enforcement,
		Pinned:           true,
		Net:              net,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: unmet,
		ProbedAt:         ts,
	}
}

func TestCapabilitySnapshotRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	snap := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")
	if out, err := s.InsertNew("prod", Entry{
		Host:           "192.0.2.10",
		Port:           22,
		User:           "deploy",
		AddedAt:        time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
		Fingerprint:    "SHA256:abc",
		HostCapability: snap,
	}); err != nil || !out.Committed || out.Uncertain {
		t.Fatalf("InsertNew: out=%+v err=%v", out, err)
	}

	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reopened.Get("prod")
	if !ok {
		t.Fatal("reopened missing prod")
	}
	if !got.HostCapability.Equal(snap) || got.CapabilityRev != 1 || got.RegistrationID == "" {
		t.Fatalf("round-trip mismatch: %+v snap=%+v", got, got.HostCapability)
	}
	// Verify empty [] (not null) persisted on disk.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatal("invalid JSON on disk")
	}
	var disk map[string]map[string]any
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	hc := disk["prod"]["host_capability"].(map[string]any)
	if _, ok := hc["label_clause_unmet"].([]any); !ok {
		t.Fatalf("label_clause_unmet persisted as non-array: %#v", hc["label_clause_unmet"])
	}
}

func TestCapabilitySnapshotLegacyUnknown(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"legacy_no_field", `{"web":{"host":"192.0.2.1","port":22,"user":"ops","added_at":"2026-12-18T09:00:00Z","fingerprint":"SHA256:fp1"}}`},
		{"corrupt_string", `{"web":{"host":"192.0.2.1","port":22,"user":"ops","added_at":"2026-12-18T09:00:00Z","fingerprint":"SHA256:fp1","host_capability":"garbage"}}`},
		{"wrong_type_pinned", `{"web":{"host":"192.0.2.1","port":22,"user":"ops","added_at":"2026-12-18T09:00:00Z","fingerprint":"SHA256:fp1","host_capability":{"enforcement":"kernel","pinned":"yes","net":false,"label":"x","label_clause_unmet":[],"probed_at":"2026-12-18T10:00:00Z"}}}`},
		{"incomplete_missing_unmet", `{"web":{"host":"192.0.2.1","port":22,"user":"ops","added_at":"2026-12-18T09:00:00Z","fingerprint":"SHA256:fp1","host_capability":{"enforcement":"kernel","pinned":true,"net":false,"label":"x","probed_at":"2026-12-18T10:00:00Z"}}}`},
		{"null_unmet", `{"web":{"host":"192.0.2.1","port":22,"user":"ops","added_at":"2026-12-18T09:00:00Z","fingerprint":"SHA256:fp1","host_capability":{"enforcement":"kernel","pinned":true,"net":false,"label":"x","label_clause_unmet":null,"probed_at":"2026-12-18T10:00:00Z"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := New(path)
			if err != nil {
				t.Fatalf("Load failed on %s: %v", tc.name, err)
			}
			e, ok := s.Get("web")
			if !ok || e.Host != "192.0.2.1" || e.Fingerprint != "SHA256:fp1" || e.HostCapability != nil {
				t.Fatalf("Load=%+v ok=%v", e, ok)
			}
			if view := capability.ViewFromSnapshot(e.HostCapability); view.Enforcement != capability.EnforcementUnknown {
				t.Fatalf("view=%+v want unknown", view)
			}
			// ReadCurrent (used by v2 approvals) must also succeed without losing server identity.
			route, digest, err := s.ReadCurrent("web")
			if err != nil || route.ResolvedHost != "192.0.2.1" || route.TrustedHostFingerprint != "SHA256:fp1" || digest == "" {
				t.Fatalf("ReadCurrent=%+v digest=%q err=%v", route, digest, err)
			}
		})
	}

	// Whole-file malformed JSON still fails closed.
	badPath := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(badPath, []byte(`{"web": {`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(badPath); err == nil {
		t.Fatal("malformed whole file accepted")
	}
}

func TestCapabilitySnapshotDeepCopy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	inSnap := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z", "c1")
	if err := s.Add("web", Entry{Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now().UTC(), HostCapability: inSnap}); err != nil {
		t.Fatal(err)
	}
	// Mutating caller's input snapshot must not affect stored entry.
	inSnap.Label = "tampered"
	inSnap.LabelClauseUnmet[0] = "tampered"

	g1, ok := s.Get("web")
	if !ok || g1.HostCapability.Label == "tampered" || g1.HostCapability.LabelClauseUnmet[0] != "c1" {
		t.Fatalf("input mutation leaked: %+v", g1.HostCapability)
	}
	// Mutating Get result must not affect registry.
	g1.HostCapability.Label = "mutated-get"
	g1.HostCapability.LabelClauseUnmet[0] = "mutated-get"

	all := s.List()
	if all["web"].HostCapability.Label != "kernel-jailed (read-only label not enabled in this build)" || all["web"].HostCapability.LabelClauseUnmet[0] != "c1" {
		t.Fatalf("Get mutation leaked: %+v", all["web"].HostCapability)
	}
	// Mutating List result must not affect registry.
	all["web"].HostCapability.LabelClauseUnmet[0] = "mutated-list"
	g2, _ := s.Get("web")
	if g2.HostCapability.LabelClauseUnmet[0] != "c1" {
		t.Fatalf("List mutation leaked: %+v", g2.HostCapability)
	}
}

func TestCapabilityUpdateIdentity(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: now, Fingerprint: "SHA256:old"}); err != nil {
		t.Fatal(err)
	}
	orig, _ := s.Get("web")
	origID := IdentityOf(orig)

	// Delete and re-add exact same fields (even carrying the old RegistrationID/CapabilityRev)
	// in the same wall-clock second -> must mint a distinct RegistrationID and reset CapabilityRev.
	if err := s.Remove("web"); err != nil {
		t.Fatal(err)
	}
	reused := orig.Clone()
	reused.CapabilityRev = 99
	if _, err := s.InsertNew("web", reused); err != nil {
		t.Fatal(err)
	}
	readded, _ := s.Get("web")
	if readded.RegistrationID == orig.RegistrationID || readded.CapabilityRev != 0 {
		t.Fatalf("InsertNew preserved caller identity/rev: orig=%+v readded=%+v", orig, readded)
	}
	disp, err := s.UpdateCapability("web", origID, orig.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z"))
	if err != nil || disp != CapStaleIdentity {
		t.Fatalf("same-second replacement: disp=%s err=%v", disp, err)
	}
	cur, _ := s.Get("web")
	if cur.HostCapability != nil {
		t.Fatalf("stale identity wrote capability: %+v", cur.HostCapability)
	}

	// Deleted alias -> CapStaleIdentity.
	curID := IdentityOf(cur)
	if err := s.Remove("web"); err != nil {
		t.Fatal(err)
	}
	disp, err = s.UpdateCapability("web", curID, cur.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z"))
	if err != nil || disp != CapStaleIdentity {
		t.Fatalf("deleted alias: disp=%s err=%v", disp, err)
	}
}

func TestCapabilityUpdateStaleCAS(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	e0, _ := s.Get("web")
	id := IdentityOf(e0)

	// Barrier schedule (§7): A captures V0, B commits V1, A tries with later timestamp & stale V0.
	bDone := make(chan struct{})
	aRes := make(chan CapUpdateDisposition, 1)
	go func() {
		<-bDone
		d, err := s.UpdateCapability("web", id, e0.CapabilityRev, sampleSnap(capability.EnforcementClassifier, true, "2026-12-18T10:05:00Z"))
		if err != nil {
			t.Errorf("A UpdateCapability err: %v", err)
		}
		aRes <- d
	}()

	snapB := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:01:00Z")
	if d, err := s.UpdateCapability("web", id, e0.CapabilityRev, snapB); err != nil || d != CapUpdated {
		t.Fatalf("B commit: d=%s err=%v", d, err)
	}
	close(bDone)
	if d := <-aRes; d != CapStaleObservation {
		t.Fatalf("A disposition = %s, want %s", d, CapStaleObservation)
	}

	// Timestamp regression rejected even with current token.
	e1, _ := s.Get("web")
	if d, err := s.UpdateCapability("web", id, e1.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:59Z")); err != nil || d != CapTimestampRegression {
		t.Fatalf("regression: d=%s err=%v", d, err)
	}
	// Equal 1-second timestamp allowed with current token.
	snapEq := sampleSnap(capability.EnforcementKernel, true, "2026-12-18T10:01:00Z")
	if d, err := s.UpdateCapability("web", id, e1.CapabilityRev, snapEq); err != nil || d != CapUpdated {
		t.Fatalf("equal timestamp: d=%s err=%v", d, err)
	}
}

func TestCapabilityUpdatePersistFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	snap1 := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC(), HostCapability: snap1}); err != nil {
		t.Fatal(err)
	}
	e, _ := s.Get("web")

	// Corrupt disk state must fail write rather than being overwritten from memory.
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCapability("web", IdentityOf(e), e.CapabilityRev, sampleSnap(capability.EnforcementKernel, true, "2026-12-18T10:05:00Z")); err == nil {
		t.Fatal("UpdateCapability overwrote corrupt disk file")
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "{corrupt" {
		t.Fatalf("corrupt disk file was altered: %q", raw)
	}

	// Restore valid file and verify post-rename uncertainty invalidates cache without claiming committed.
	if err := os.WriteFile(path, []byte(`{"web":{"host":"192.0.2.1","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	s.postRenameHook = func() error { return errors.New("injected post-rename sync failure") }
	out, err := s.InsertNew("db", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()})
	if err == nil || out.Committed || !out.Uncertain {
		t.Fatalf("post-rename failure: out=%+v err=%v", out, err)
	}
	s.postRenameHook = nil
	// Re-reading picks up the renamed file cleanly.
	if _, ok := s.Get("db"); !ok {
		t.Fatal("cache was not invalidated after uncertain post-rename outcome")
	}
}

func TestCapabilityUpdateConcurrentWriters(t *testing.T) {
	if os.Getenv("SSHGATE_REG_CHILD_ALIAS") != "" {
		path := os.Getenv("SSHGATE_REG_CHILD_PATH")
		alias := os.Getenv("SSHGATE_REG_CHILD_ALIAS")
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.InsertNew(alias, Entry{Host: "192.0.2.99", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s1, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Add("a", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent cross-instance + cross-process writers must preserve every alias.
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			inst := s1
			if i%2 == 1 {
				inst = s2
			}
			_, err := inst.InsertNew(fmt.Sprintf("inst-%d", i), Entry{Host: "192.0.2.10", Port: 22, User: "u", AddedAt: time.Now().UTC()})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestCapabilityUpdateConcurrentWriters$")
			cmd.Env = append(os.Environ(),
				"SSHGATE_REG_CHILD_PATH="+path,
				fmt.Sprintf("SSHGATE_REG_CHILD_ALIAS=proc-%d", i),
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("child %d: %v: %s", i, err, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(reopened.List()); got != 11 {
		t.Fatalf("reopened has %d entries, want 11 (a + 6 inst + 4 proc)", got)
	}
}

func TestRegistryDelayedReloadCannotOverwriteCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"success", "failure", "missing"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			s, err := New(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Add("initial", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}

			// Mutate disk out-of-band so reloadIfChanged enters the read path.
			switch mode {
			case "success":
				if err := os.WriteFile(path, []byte(`{"stale":{"host":"192.0.2.2","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case "failure":
				if err := os.WriteFile(path, []byte(`{bad`), 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}

			atBarrier := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			s.beforeReloadPublish = func() {
				once.Do(func() {
					close(atBarrier)
					<-release
				})
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = s.Get("initial")
			}()
			<-atBarrier

			// Restore valid disk if mode was failure so newer Add commits cleanly.
			if mode == "failure" {
				if err := os.WriteFile(path, []byte(`{"initial":{"host":"192.0.2.1","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Add("winner", Entry{Host: "192.0.2.9", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			winnerHash := s.lastHash
			s.mu.Unlock()
			close(release)
			<-done
			s.beforeReloadPublish = nil

			s.mu.Lock()
			afterHash := s.lastHash
			s.mu.Unlock()
			if afterHash != winnerHash {
				t.Fatalf("mode %s: delayed reload overwrote committed lastHash", mode)
			}
			if _, ok := s.Get("winner"); !ok {
				t.Fatalf("mode %s: delayed reload overwrote newer committed winner", mode)
			}
		})
	}
}

func TestRegistryInsertNewConcurrent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	const workers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	winners := 0
	conflicts := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := New(path)
			if err != nil {
				t.Errorf("New %d: %v", i, err)
				return
			}
			<-start
			out, err := s.InsertNew("contested", Entry{
				Host:    fmt.Sprintf("192.0.2.%d", i+1),
				Port:    22,
				User:    "u",
				AddedAt: time.Now().UTC(),
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && out.Committed && !out.Uncertain:
				winners++
			case errors.Is(err, ErrAliasExists) && !out.Committed && !out.Uncertain:
				conflicts++
			default:
				t.Errorf("worker %d unexpected: out=%+v err=%v", i, out, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if winners != 1 || conflicts != workers-1 {
		t.Fatalf("winners=%d conflicts=%d want 1 and %d", winners, conflicts, workers-1)
	}
}
