package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

type capFakeSSH struct {
	mu    sync.Mutex
	calls []string
	fn    func(ctx context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error)
}

func (f *capFakeSSH) Run(ctx context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, host+":"+cmd)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, host, user, port, cmd)
	}
	return nil, nil, 0, nil
}

func (f *capFakeSSH) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Wall() time.Time        { return c.t }
func (c fixedClock) Elapsed() time.Duration { return 0 }

func newCapTestServers(t *testing.T, entries map[string]registry.Entry) (*registry.Servers, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "servers.json")
	s, err := registry.New(path)
	if err != nil {
		t.Fatal(err)
	}
	for alias, e := range entries {
		if err := s.Add(alias, e); err != nil {
			t.Fatal(err)
		}
	}
	return s, path
}

func TestStatusCapabilityRefresh(t *testing.T) {
	t.Parallel()
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"web": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
		"old": {Host: "192.0.2.2", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true},
		"off": {
			Host: "192.0.2.3", Port: 22, User: "ops",
			AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
			HostCapability: &capability.Snapshot{
				Enforcement:      capability.EnforcementKernel,
				Pinned:           true,
				Net:              false,
				Label:            "kernel-jailed (read-only label not enabled in this build)",
				LabelClauseUnmet: []string{},
				ProbedAt:         "2026-12-18T10:00:00Z",
			},
		},
	})
	ts := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	sshFake := &capFakeSSH{fn: func(_ context.Context, host, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		switch host {
		case "192.0.2.1":
			if cmd == "" {
				return []byte("SSHGATE_OK\n"), nil, 0, nil
			}
			return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}`), nil, 0, nil
		case "192.0.2.2":
			if cmd == "" {
				return []byte("SSHGATE_OK\n"), nil, 0, nil
			}
			// Old gate without SSHGATE_JAIL -> exit 77; liveness stays true!
			return nil, []byte("gate: write commands require a SSHGATE_SIG prefix"), 77, nil
		default:
			return nil, nil, -1, errors.New("connection refused")
		}
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: ts}}
	out, err := r.Status(context.Background(), StatusInput{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	byAlias := map[string]ServerStatus{}
	for _, s := range out.Servers {
		byAlias[s.Alias] = s
	}
	// web: reachable + fresh persisted observation
	web := byAlias["web"]
	if !web.Reachable || !web.HostCapability.IsComplete() || web.HostCapability.ProbedAt != "2026-12-18T12:00:00Z" || web.CapabilityError != "" {
		t.Fatalf("web=%+v", web)
	}
	// old: reachable stays true despite SSHGATE_JAIL exit 77; capability stays unknown with capability_error
	old := byAlias["old"]
	if !old.Reachable || old.HostCapability.IsComplete() || old.HostCapability.Enforcement != capability.EnforcementUnknown || old.CapabilityError == "" {
		t.Fatalf("old=%+v", old)
	}
	// off: unreachable, retains prior stored snapshot with unchanged timestamp and no capability_error
	off := byAlias["off"]
	if off.Reachable || !off.HostCapability.IsComplete() || off.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" || off.CapabilityError != "" {
		t.Fatalf("off=%+v", off)
	}

	reopened, err := registry.New(path)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := reopened.Get("web")
	if !ok || e.HostCapability == nil || e.HostCapability.ProbedAt != "2026-12-18T12:00:00Z" {
		t.Fatalf("persisted web capability missing: %+v", e.HostCapability)
	}
}

func TestPingCapabilityRefresh(t *testing.T) {
	t.Parallel()
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"api": {Host: "192.0.2.10", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	ts := time.Date(2026, 12, 18, 12, 30, 0, 0, time.UTC)
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":true,"label":"kernel-jailed (network open — not read-only)","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: ts}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "api"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !out.Reachable || !out.HostCapability.IsComplete() || !*out.HostCapability.Net || out.HostCapability.ProbedAt != "2026-12-18T12:30:00Z" {
		t.Fatalf("PingOutput=%+v", out)
	}
	reopened, _ := registry.New(path)
	e, _ := reopened.Get("api")
	if e.HostCapability == nil || !e.HostCapability.Net || e.HostCapability.ProbedAt != "2026-12-18T12:30:00Z" {
		t.Fatalf("reopened api=%+v", e.HostCapability)
	}
}

func TestCapabilityRefreshFailureKeepsTimestamp(t *testing.T) {
	t.Parallel()
	oldSnap := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"api": {Host: "192.0.2.10", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: oldSnap},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return []byte("{malformed"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "api"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !out.Reachable || out.CapabilityError == "" {
		t.Fatalf("expected reachable + capability_error: %+v", out)
	}
	if !out.HostCapability.IsComplete() || out.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("failed refresh altered prior observation/timestamp: %+v", out.HostCapability)
	}
	reopened, _ := registry.New(path)
	e, _ := reopened.Get("api")
	if e.HostCapability == nil || e.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("disk timestamp altered after failed refresh: %+v", e.HostCapability)
	}
}

func TestCapabilityRefreshUnavailableIsObservation(t *testing.T) {
	t.Parallel()
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"broken": {Host: "192.0.2.11", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	ts := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return []byte(`{"v":1,"enforcement":"unavailable","pinned":true,"net":false,"label":"read jail unavailable","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: ts}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "broken"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !out.Reachable || out.CapabilityError != "" {
		t.Fatalf("complete unavailable should be a successful observation, not capability_error: %+v", out)
	}
	if !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementUnavailable || out.HostCapability.ProbedAt != "2026-12-18T13:00:00Z" {
		t.Fatalf("unavailable view mismatch: %+v", out.HostCapability)
	}
	reopened, _ := registry.New(path)
	e, _ := reopened.Get("broken")
	if e.HostCapability == nil || e.HostCapability.Enforcement != capability.EnforcementUnavailable || e.HostCapability.ProbedAt != "2026-12-18T13:00:00Z" {
		t.Fatalf("unavailable observation not persisted: %+v", e.HostCapability)
	}
}

func TestCapabilityRefreshPersistenceFailure(t *testing.T) {
	t.Parallel()
	oldSnap := &capability.Snapshot{
		Enforcement:      capability.EnforcementClassifier,
		Pinned:           false,
		Net:              true,
		Label:            "classifier-only",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"api": {Host: "192.0.2.12", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: oldSnap},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		// Corrupt servers.json on disk right before UpdateCapability commits.
		_ = os.WriteFile(path, []byte("{corrupt"), 0o600)
		return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "api"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !out.Reachable || !strings.Contains(out.CapabilityError, "persist") {
		t.Fatalf("expected reachable + persist capability_error: %+v", out)
	}
	if out.HostCapability.Enforcement != capability.EnforcementClassifier || out.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("persist failure published uncommitted observation: %+v", out.HostCapability)
	}
}

func TestListServersStoredCapability(t *testing.T) {
	t.Parallel()
	snap := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"a": {Host: "192.0.2.1", Port: 22, User: "u", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: snap},
		"b": {Host: "192.0.2.2", Port: 22, User: "u", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{}
	r := &Runner{Servers: servers, SSH: sshFake}
	out, err := r.ListServers(context.Background(), ListServersInput{})
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if sshFake.callCount() != 0 {
		t.Fatalf("ListServers performed %d SSH call(s); must stay 100%% local", sshFake.callCount())
	}
	if len(out.Servers) != 2 {
		t.Fatalf("len=%d", len(out.Servers))
	}
	if !out.Servers[0].HostCapability.IsComplete() || out.Servers[0].HostCapability.ProbedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("server a capability=%+v", out.Servers[0].HostCapability)
	}
	bJSON, err := json.Marshal(out.Servers[1].HostCapability)
	if err != nil || string(bJSON) != `{"enforcement":"unknown"}` {
		t.Fatalf("server b capability JSON=%s err=%v", bJSON, err)
	}
}

func TestLabelContractMCP(t *testing.T) {
	t.Parallel()
	// Producer label is copied verbatim (including UTF-8 em-dash) and never
	// reconstructed from enforcement/tier.
	customLabel := "custom future producer label — verbatim"
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"fut": {Host: "192.0.2.20", Port: 22, User: "u", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":true,"label":"` + customLabel + `","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "fut"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if out.HostCapability.Label != customLabel {
		t.Fatalf("label = %q; want verbatim %q", out.HostCapability.Label, customLabel)
	}
}

func TestCapabilityRefreshAliasChanged(t *testing.T) {
	t.Parallel()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"web": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Fingerprint: "SHA256:old"},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		// Replace alias mid-probe with a brand new host (even same wall second).
		_ = servers.Remove("web")
		_, _ = servers.InsertNew("web", registry.Entry{
			Host: "192.0.2.99", Port: 22, User: "ops",
			AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Fingerprint: "SHA256:new",
		})
		return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"old-host-label","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "web"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if out.CapabilityError == "" {
		t.Fatalf("expected capability_error when alias replaced mid-probe: %+v", out)
	}
	if out.HostCapability.IsComplete() {
		t.Fatalf("old host's probe leaked onto replacement view: %+v", out.HostCapability)
	}
	cur, ok := servers.Get("web")
	if !ok || cur.Fingerprint != "SHA256:new" || cur.HostCapability != nil {
		t.Fatalf("old host's probe contaminated replacement registry entry: %+v", cur)
	}
}

// ---------------------------------------------------------------------
// Standalone srcmut proof leaves for P-M-CAPABILITY-REFRESH / failed-stamp
// ---------------------------------------------------------------------

func TestCapabilityFailedRefreshDirect(t *testing.T) {
	oldSnap := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
	next, _, refreshed := resolveFailedRefresh(oldSnap, time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC), "probe timeout")
	if refreshed || (next != nil && next.ProbedAt != "2026-12-18T10:00:00Z") {
		t.Fatalf("MUTATION-EFFECT failed-refresh-restamped-direct\nrefreshed=%v next=%+v", refreshed, next)
	}
}

func TestCapabilityFailedRefreshEffect(t *testing.T) {
	oldSnap := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
	servers, path := newCapTestServers(t, map[string]registry.Entry{
		"web": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: oldSnap},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return nil, []byte("timeout"), -1, errors.New("probe timeout")
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "web"})
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	reopened, _ := registry.New(path)
	e, _ := reopened.Get("web")
	if out.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" || e.HostCapability == nil || e.HostCapability.ProbedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("MUTATION-EFFECT failed-refresh-restamped\nout=%+v disk=%+v", out.HostCapability, e.HostCapability)
	}
}

func TestCapabilitySuccessfulRefreshControl(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"web": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "" {
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		}
		return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}`), nil, 0, nil
	}}
	r := &Runner{Servers: servers, SSH: sshFake, Clock: fixedClock{t: time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)}}
	out, err := r.Ping(context.Background(), PingInput{Alias: "web"})
	if err != nil || !out.Reachable || !out.HostCapability.IsComplete() || out.HostCapability.ProbedAt != "2026-12-18T16:00:00Z" {
		t.Fatalf("successful refresh control failed: out=%+v err=%v", out, err)
	}
}
