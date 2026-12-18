package tools

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// StatusInput is the JSON input to sshgate.status. The tool takes no
// parameters; the empty struct is here so the SDK derives an empty
// object schema.
type StatusInput struct{}

// SignerStatus captures the signer-socket health probe. Path is
// the configured socket path so operators can see what the MCP is
// pointed at. Reachable is true iff a TCP-style dial succeeded;
// Error is set on failure and carries the dial error string.
type SignerStatus struct {
	Path      string `json:"path"`
	Reachable bool   `json:"reachable"`
	// Configured is true when the socket file EXISTS (a signer daemon
	// is installed), regardless of whether the dial succeeded. On Tier 1
	// (read-only, no signer) the socket file is absent, so Configured is
	// false and an unreachable signer is the NORMAL, expected state —
	// not something to debug. Audit M4.
	Configured bool   `json:"configured"`
	// Permission is true when the socket file EXISTS but the dial was
	// refused with a permission error — the MCP process is not in the
	// sshgatesigner group (membership inactive until a fresh login + Claude
	// Code relaunch). This is NOT a dead daemon; it has a different fix.
	Permission bool   `json:"permission,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ServerStatus is one row in StatusOutput.Servers. PingMS is the
// round-trip in milliseconds on success and omitted on failure;
// Error carries a short failure summary suitable for surfacing to
// Claude. ReadOnly surfaces the server's WRITE TIER from the registry
// (true = Tier-1 writes denied at the gate; false/absent = Tier-2
// signed-write), independent of read-jail enforcement. HostCapability carries
// the latest complete or unknown host read-jail observation; CapabilityError
// carries bounded transient refresh/persistence failure text without
// restamping a prior observation.
type ServerStatus struct {
	Alias           string          `json:"alias"`
	Reachable       bool            `json:"reachable"`
	PingMS          int64           `json:"ping_ms,omitempty"`
	Error           string          `json:"error,omitempty"`
	ReadOnly        bool            `json:"read_only,omitempty" jsonschema:"write tier only: true means Tier-1 (writes denied at the gate); false/omitted means Tier-2 (signed writes). Independent of read-jail enforcement."`
	HostCapability  capability.View `json:"host_capability"`
	CapabilityError string          `json:"capability_error,omitempty"`
}

// ExecutorStatus captures the optional local sshgate-executor socket probe
// (spec C3). Configured is true when Path exists on disk; Reachable is true
// iff Probe succeeded (0700 owner dir + dial + SO_PEERCRED match).
type ExecutorStatus struct {
	Path       string `json:"path,omitempty"`
	Reachable  bool   `json:"reachable"`
	Configured bool   `json:"configured"`
	Error      string `json:"error,omitempty"`
}

// ApprovalQueueStatus summarizes the signer's v2 approval queue via bounded
// approval_list_v2 pagination (spec E59). Omitted when the signer is unreachable
// or does not support v2 approvals.
type ApprovalQueueStatus struct {
	Pending              int    `json:"pending"`
	Approved             int    `json:"approved"`
	Denied               int    `json:"denied"`
	Canceled             int    `json:"canceled"`
	Expired              int    `json:"expired"`
	Error                int    `json:"error"`
	AwaitingReport       int    `json:"awaiting_report"`
	Total                int    `json:"total"`
	OldestPendingSeconds *int64 `json:"oldest_pending_seconds,omitempty"`
	Truncated            bool   `json:"truncated,omitempty"`
	ProbeError           string `json:"probe_error,omitempty"`
}

// ExecutorQueueStatus summarizes the local sshgate-executor job queue via
// bounded exec_list pagination (spec E59). Omitted when the executor is
// unreachable or not configured.
type ExecutorQueueStatus struct {
	Submitted    int    `json:"submitted"`
	Acknowledged int    `json:"acknowledged"`
	Approved     int    `json:"approved"`
	Executing    int    `json:"executing"`
	Final        int    `json:"final"`
	Total        int    `json:"total"`
	Truncated    bool   `json:"truncated,omitempty"`
	ProbeError   string `json:"probe_error,omitempty"`
}

// StatusOutput is the structured result of sshgate.status. The
// signer block stands on its own (always present); Servers is the
// alphabetically-sorted per-registered-server health view.
type StatusOutput struct {
	SignerSocket   SignerStatus         `json:"signer_socket"`
	ApprovalQueue  *ApprovalQueueStatus `json:"approval_queue,omitempty"`
	ExecutorSocket *ExecutorStatus      `json:"executor_socket,omitempty"`
	ExecutorQueue  *ExecutorQueueStatus `json:"executor_queue,omitempty"`
	Servers        []ServerStatus       `json:"servers"`
}

const (
	// statusSignerDialTimeout bounds the signer-socket probe. It
	// is intentionally short: we are checking that the socket file is
	// connectable, not initiating an approval round-trip.
	statusSignerDialTimeout = 2 * time.Second
	// statusServerDialTimeout bounds a single server's SSH dial + the
	// SSHGATE_OK probe. 5s matches the spec's "short timeout" budget.
	statusServerDialTimeout = 5 * time.Second
	// statusServerProbeWorkers caps the parallel SSH probe pool so
	// status against many servers does not fan out unboundedly
	// (go.md §3.11).
	statusServerProbeWorkers = 4
	// statusQueueProbeTimeout bounds best-effort E59 queue list pagination so
	// status stays snappy even under contention.
	statusQueueProbeTimeout = 3 * time.Second
	statusQueueMaxPages     = 50
)

// Status concurrently probes the signer socket and every registered
// server. Servers are dialled in parallel, capped at
// statusServerProbeWorkers. Each per-server probe sends the empty
// SSH_ORIGINAL_COMMAND (gate replies SSHGATE_OK) and records the
// round-trip duration.
//
// Status returns an error only on a configuration problem (nil
// dependencies). Per-target failures are recorded in the output, never
// surfaced as a Go error — the tool's job is to report.
func (r *Runner) Status(ctx context.Context, _ StatusInput) (StatusOutput, error) {
	if r.Servers == nil {
		return StatusOutput{}, errors.New("tools: Servers is nil")
	}
	if r.SSH == nil {
		return StatusOutput{}, errors.New("tools: SSH is nil")
	}

	out := StatusOutput{
		SignerSocket: SignerStatus{Path: r.SignerSockPath},
	}

	// Signer socket probe, optional executor socket probe, and server probes
	// run concurrently.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		out.SignerSocket = probeSignerSocket(ctx, r.SignerSockPath)
		if out.SignerSocket.Reachable {
			if lister, ok := r.Approvals.(ApprovalLister); ok && lister != nil {
				out.ApprovalQueue = r.probeApprovalQueue(ctx, lister)
			}
		}
	}()
	if r.Executor != nil || r.ExecutorSockPath != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := r.probeExecutorSocket(ctx)
			out.ExecutorSocket = &st
			if st.Reachable && r.Executor != nil {
				out.ExecutorQueue = r.probeExecutorQueue(ctx)
			}
		}()
	}

	servers := r.snapshotRegistry()
	statuses := make([]ServerStatus, len(servers))

	jobs := make(chan int, len(servers))
	workers := statusServerProbeWorkers
	if workers > len(servers) {
		workers = len(servers)
	}
	var workerWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for i := range jobs {
				statuses[i] = r.probeServer(ctx, servers[i])
			}
		}()
	}
	for i := range servers {
		jobs <- i
	}
	close(jobs)
	workerWG.Wait()
	wg.Wait()

	out.Servers = statuses
	return out, nil
}

// registryRow pairs an alias with its pre-probe registry Entry snapshot so
// status/ping workers never hold r.Servers's lock during SSH and retain exact
// registration identity + prior capability_rev for CAS persistence.
type registryRow struct {
	alias string
	entry registry.Entry
}

// snapshotRegistry returns the registry contents sorted alphabetically
// by alias, decoupling the worker pool from the registry's lock.
func (r *Runner) snapshotRegistry() []registryRow {
	raw := r.Servers.List()
	rows := make([]registryRow, 0, len(raw))
	for alias, e := range raw {
		rows = append(rows, registryRow{alias: alias, entry: e})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].alias < rows[j].alias })
	return rows
}

// probeServer runs the SSHGATE_OK liveness probe and (when reachable) a
// best-effort SSHGATE_JAIL capability refresh inside one shared 5s per-server
// timeout budget. Liveness and ping_ms remain independent of capability refresh
// failures, and unreachable hosts retain their last stored host_capability.
func (r *Runner) probeServer(ctx context.Context, row registryRow) ServerStatus {
	probeCtx, cancel := context.WithTimeout(ctx, statusServerDialTimeout)
	defer cancel()

	start := time.Now()
	stdout, _, _, err := r.SSH.Run(probeCtx, row.entry.Host, row.entry.User, row.entry.Port, "")
	elapsed := time.Since(start)

	// Write tier and stored host capability come from the trusted registry
	// snapshot even when the host is currently unreachable.
	s := ServerStatus{
		Alias:          row.alias,
		ReadOnly:       row.entry.ReadOnly,
		HostCapability: capability.ViewFromSnapshot(row.entry.HostCapability),
	}
	if err != nil {
		s.Error = err.Error()
		return s
	}
	if !strings.Contains(string(stdout), "SSHGATE_OK") {
		s.Error = "probe response did not contain SSHGATE_OK"
		return s
	}
	s.Reachable = true
	s.PingMS = elapsed.Milliseconds()

	s.HostCapability, s.CapabilityError = r.probeCapabilityNow(probeCtx, row.alias, row.entry)
	return s
}

// probeSignerSocket dials path with a short timeout and immediately
// closes the connection. Reachable is true iff the dial succeeded.
// An empty path produces a clear "not configured" Error.
func probeSignerSocket(ctx context.Context, path string) SignerStatus {
	s := SignerStatus{Path: path}
	if path == "" {
		s.Error = "signer socket path not configured"
		return s
	}
	// Configured iff the socket file exists. Absent = Tier 1 (no signer
	// daemon installed); that is normal, not a failure. Audit M4.
	if _, err := os.Stat(path); err == nil {
		s.Configured = true
	}
	dialCtx, cancel := context.WithTimeout(ctx, statusSignerDialTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", path)
	if err != nil {
		s.Error = err.Error()
		// EACCES/EPERM on a socket that EXISTS means the process is not in
		// the sshgatesigner group (membership inactive until re-login +
		// relaunch), not a dead daemon — flag it so status gives the right
		// remediation instead of "unreachable, debug systemd".
		if s.Configured && errors.Is(err, fs.ErrPermission) {
			s.Permission = true
		}
		return s
	}
	_ = conn.Close()
	s.Reachable = true
	return s
}

func (r *Runner) probeExecutorSocket(ctx context.Context) ExecutorStatus {
	s := ExecutorStatus{Path: r.ExecutorSockPath}
	if s.Path != "" {
		if _, err := os.Stat(s.Path); err == nil {
			s.Configured = true
		}
	}
	client := r.Executor
	if client == nil {
		client = &execclient.Client{SocketPath: s.Path}
	}
	if err := client.Probe(ctx); err != nil {
		s.Error = err.Error()
		return s
	}
	s.Reachable = true
	s.Configured = true
	return s
}

func (r *Runner) probeApprovalQueue(ctx context.Context, lister ApprovalLister) *ApprovalQueueStatus {
	probeCtx, cancel := context.WithTimeout(ctx, statusQueueProbeTimeout)
	defer cancel()

	q := &ApprovalQueueStatus{}
	seen := make(map[string]bool)
	var oldestPending time.Time
	cursor := ""
	for page := 0; page < statusQueueMaxPages; page++ {
		items, next, err := lister.List(probeCtx, listPageLimit, cursor)
		if err != nil {
			if errors.Is(err, approvalwire.ErrSignerIncompatible) {
				return nil
			}
			return &ApprovalQueueStatus{ProbeError: err.Error()}
		}
		for _, s := range items {
			if seen[s.RequestID] {
				continue
			}
			seen[s.RequestID] = true
			q.Total++
			if s.Class == ap.ClassAwaitingReport {
				q.AwaitingReport++
			}
			switch s.ApprovalStatus {
			case ap.ApprovalPending:
				q.Pending++
				if !s.CreatedAt.IsZero() && (oldestPending.IsZero() || s.CreatedAt.Before(oldestPending)) {
					oldestPending = s.CreatedAt
				}
			case ap.ApprovalApproved:
				q.Approved++
			case ap.ApprovalDenied:
				q.Denied++
			case ap.ApprovalCanceled:
				q.Canceled++
			case ap.ApprovalExpired:
				q.Expired++
			case ap.ApprovalError:
				q.Error++
			}
		}
		if next == "" || next == cursor || len(items) == 0 {
			break
		}
		if page == statusQueueMaxPages-1 {
			q.Truncated = true
		}
		cursor = next
	}
	if !oldestPending.IsZero() {
		ageSec := int64(r.syncClock().Wall().UTC().Sub(oldestPending) / time.Second)
		if ageSec < 0 {
			ageSec = 0
		}
		q.OldestPendingSeconds = &ageSec
	}
	return q
}

func (r *Runner) probeExecutorQueue(ctx context.Context) *ExecutorQueueStatus {
	probeCtx, cancel := context.WithTimeout(ctx, statusQueueProbeTimeout)
	defer cancel()

	q := &ExecutorQueueStatus{}
	seen := make(map[string]bool)
	cursor := ""
	for page := 0; page < statusQueueMaxPages; page++ {
		items, next, err := r.Executor.List(probeCtx, listPageLimit, cursor)
		if err != nil {
			return &ExecutorQueueStatus{ProbeError: err.Error()}
		}
		for _, it := range items {
			if it.Job == nil || seen[it.RequestID] {
				continue
			}
			seen[it.RequestID] = true
			q.Total++
			switch it.Job.ExecutionStatus {
			case ap.JobSubmitted:
				q.Submitted++
			case ap.JobAcknowledged:
				q.Acknowledged++
			case ap.JobApproved:
				q.Approved++
			case ap.JobExecuting:
				q.Executing++
			case ap.JobFinal:
				q.Final++
			}
		}
		if next == "" || next == cursor || len(items) == 0 {
			break
		}
		if page == statusQueueMaxPages-1 {
			q.Truncated = true
		}
		cursor = next
	}
	return q
}
