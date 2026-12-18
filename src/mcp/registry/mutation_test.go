package registry

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
)

// Standalone source-mutation leaves for B1 registry protections
// (docs/plans/v0.2/read-jail-p5-plan.md §7).

func TestCapabilityAliasReplacedDirect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: t0, Fingerprint: "SHA256:old"}); err != nil {
		t.Fatal(err)
	}
	orig, _ := s.Get("web")
	if err := s.Add("web", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: t0, Fingerprint: "SHA256:new"}); err != nil {
		t.Fatal(err)
	}
	disp, err := s.UpdateCapability("web", IdentityOf(orig), orig.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if disp != CapStaleIdentity {
		t.Logf("replaced registration accepted stale identity: disp=%s", disp)
		t.Fatal("MUTATION-EFFECT wrong-host-capability-direct")
	}
}

func TestCapabilityAliasReplacedEffect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: t0, Fingerprint: "SHA256:old"}); err != nil {
		t.Fatal(err)
	}
	orig, _ := s.Get("web")
	if err := s.Add("web", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: t0, Fingerprint: "SHA256:new"}); err != nil {
		t.Fatal(err)
	}
	_, _ = s.UpdateCapability("web", IdentityOf(orig), orig.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z"))
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	cur, ok := reopened.Get("web")
	if !ok || cur.Host != "192.0.2.2" {
		t.Fatalf("unexpected entry: %+v", cur)
	}
	if cur.HostCapability != nil {
		t.Logf("replacement host received old host capability: %+v", cur.HostCapability)
		t.Fatal("MUTATION-EFFECT wrong-host-capability")
	}
}

func TestCapabilitySameIdentityControl(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("web", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	cur, _ := s.Get("web")
	snap := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")
	disp, err := s.UpdateCapability("web", IdentityOf(cur), cur.CapabilityRev, snap)
	if err != nil || disp != CapUpdated {
		t.Fatalf("same identity update failed: disp=%s err=%v", disp, err)
	}
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := reopened.Get("web")
	if !got.HostCapability.Equal(snap) {
		t.Fatalf("reopened capability mismatch: %+v", got.HostCapability)
	}
}

func TestCapabilityStaleObservationDirect(t *testing.T) {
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
	v0 := e0.CapabilityRev
	if disp, err := s.UpdateCapability("web", id, v0, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:01:00Z")); err != nil || disp != CapUpdated {
		t.Fatalf("B commit: disp=%s err=%v", disp, err)
	}
	// Timestamp >= B's so timestamp check cannot mask missing prior-token check (§7).
	disp, err := s.UpdateCapability("web", id, v0, sampleSnap(capability.EnforcementClassifier, true, "2026-12-18T10:02:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if disp != CapStaleObservation {
		t.Logf("stale observation token accepted: disp=%s", disp)
		t.Fatal("MUTATION-EFFECT stale-observation-accepted-direct")
	}
}

func TestCapabilityStaleObservationEffect(t *testing.T) {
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
	v0 := e0.CapabilityRev
	snapB := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:01:00Z")
	if disp, err := s.UpdateCapability("web", id, v0, snapB); err != nil || disp != CapUpdated {
		t.Fatalf("B commit: disp=%s err=%v", disp, err)
	}
	_, _ = s.UpdateCapability("web", id, v0, sampleSnap(capability.EnforcementClassifier, true, "2026-12-18T10:02:00Z"))
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := reopened.Get("web")
	if !got.HostCapability.Equal(snapB) {
		t.Logf("newer observation overwritten by stale writer: %+v", got.HostCapability)
		t.Fatal("MUTATION-EFFECT stale-observation-overwritten")
	}
}

func TestCapabilityCurrentObservationControl(t *testing.T) {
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
	if disp, err := s.UpdateCapability("web", id, e0.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:01:00Z")); err != nil || disp != CapUpdated {
		t.Fatalf("first update: disp=%s err=%v", disp, err)
	}
	e1, _ := s.Get("web")
	snap2 := sampleSnap(capability.EnforcementKernel, true, "2026-12-18T10:02:00Z")
	if disp, err := s.UpdateCapability("web", id, e1.CapabilityRev, snap2); err != nil || disp != CapUpdated {
		t.Fatalf("second update: disp=%s err=%v", disp, err)
	}
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := reopened.Get("web")
	if !got.HostCapability.Equal(snap2) {
		t.Fatalf("reopened mismatch: %+v", got.HostCapability)
	}
}

func TestCapabilityUpdateLostAliasDirect(t *testing.T) {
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
	// s2 adds unrelated alias "b" while s1's cache still holds only "a".
	if err := s2.Add("b", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	// Capture "a" identity directly from s1's existing cache without calling s1.Get (which reloads).
	s1.mu.Lock()
	ea := s1.data["a"].Clone()
	s1.mu.Unlock()
	if disp, err := s1.UpdateCapability("a", IdentityOf(ea), ea.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")); err != nil || disp != CapUpdated {
		t.Fatalf("s1 UpdateCapability: disp=%s err=%v", disp, err)
	}
	if _, ok := s1.Get("b"); !ok {
		t.Fatal("MUTATION-EFFECT registry-entry-lost-direct")
	}
}

func TestCapabilityUpdateLostAliasEffect(t *testing.T) {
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
	if err := s2.Add("b", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s1.mu.Lock()
	ea := s1.data["a"].Clone()
	s1.mu.Unlock()
	if disp, err := s1.UpdateCapability("a", IdentityOf(ea), ea.CapabilityRev, sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")); err != nil || disp != CapUpdated {
		t.Fatalf("s1 UpdateCapability: disp=%s err=%v", disp, err)
	}
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Get("b"); !ok {
		t.Fatal("MUTATION-EFFECT registry-entry-lost")
	}
}

func TestCapabilitySingleWriterControl(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("a", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	ea, _ := s.Get("a")
	snap := sampleSnap(capability.EnforcementKernel, false, "2026-12-18T10:00:00Z")
	if disp, err := s.UpdateCapability("a", IdentityOf(ea), ea.CapabilityRev, snap); err != nil || disp != CapUpdated {
		t.Fatalf("single writer update: disp=%s err=%v", disp, err)
	}
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := reopened.Get("a")
	if !got.HostCapability.Equal(snap) {
		t.Fatalf("reopened mismatch: %+v", got.HostCapability)
	}
}

func TestRegistryStalePublicationDirect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("initial", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"obsolete":{"host":"192.0.2.2","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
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
		_ = s.Load()
	}()
	<-atBarrier
	if err := s.Add("fresh", Entry{Host: "192.0.2.9", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	s.beforeReloadPublish = nil

	s.mu.Lock()
	_, hasFresh := s.data["fresh"]
	s.mu.Unlock()
	if !hasFresh {
		t.Fatal("MUTATION-EFFECT stale-registry-published-direct")
	}
}

func TestRegistryStalePublicationEffect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("initial", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"obsolete":{"host":"192.0.2.2","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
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
	if err := s.Add("fresh", Entry{Host: "192.0.2.9", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	s.beforeReloadPublish = nil

	// Check in-memory state exposed before disk changes again: Get must not serve obsolete state.
	s.mu.Lock()
	_, hasFresh := s.data["fresh"]
	s.mu.Unlock()
	if !hasFresh {
		t.Fatal("MUTATION-EFFECT stale-registry-published")
	}
	if _, ok := s.Get("fresh"); !ok {
		t.Fatal("MUTATION-EFFECT stale-registry-published")
	}
}

func TestRegistryFreshPublicationControl(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"oob":{"host":"192.0.2.5","port":22,"user":"u","added_at":"2026-12-18T09:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := s.Get("oob")
	if !ok || got.Host != "192.0.2.5" {
		t.Fatalf("fresh out-of-band reload failed: %+v ok=%v", got, ok)
	}
}

func TestProvisionAliasClaimRaceDirect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s1, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s1.InsertNew("prod", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil || !out.Committed {
		t.Fatalf("winner InsertNew: out=%+v err=%v", out, err)
	}
	out, err := s2.InsertNew("prod", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()})
	if err == nil || !errors.Is(err, ErrAliasExists) || out.Committed {
		t.Logf("conflicting InsertNew succeeded: out=%+v err=%v", out, err)
		t.Fatal("MUTATION-EFFECT alias-owner-overwritten-direct")
	}
}

func TestProvisionAliasClaimRaceEffect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s1, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s1.InsertNew("prod", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil || !out.Committed {
		t.Fatalf("winner InsertNew: out=%+v err=%v", out, err)
	}
	_, _ = s2.InsertNew("prod", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()})
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reopened.Get("prod")
	if !ok || got.Host != "192.0.2.1" {
		t.Logf("winner overwritten on disk: %+v", got)
		t.Fatal("MUTATION-EFFECT alias-owner-overwritten")
	}
}

func TestProvisionDistinctAliasControl(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.InsertNew("a", Entry{Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil || !out.Committed {
		t.Fatalf("insert a: out=%+v err=%v", out, err)
	}
	if out, err := s.InsertNew("b", Entry{Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Now().UTC()}); err != nil || !out.Committed {
		t.Fatalf("insert b: out=%+v err=%v", out, err)
	}
	reopened, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.List()) != 2 {
		t.Fatalf("distinct aliases lost: %+v", reopened.List())
	}
}
