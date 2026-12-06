//go:build integration

package integration_test

// transfer and request_grant through a real local signer (A13b F3, no
// Docker): the tools' coordinator on the signer's socket, the v2 lifecycle on
// the file store, a transfer registry as main.go loads it, and a scripted
// human who approves every card. SSH points at closed ports, so everything up
// to dispatch is the real v2 path and nothing can run.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// localFP is a canonical host fingerprint: the review snapshot refuses one
// whose base64 is not canonical.
func localFP(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// auditTransitions is the "kind:transition" rows the signer's audit log holds
// for id.
func auditTransitions(t *testing.T, path, id string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var row struct {
			Approval *ap.AuditMetadata `json:"approval"`
		}
		if json.Unmarshal(sc.Bytes(), &row) == nil && row.Approval != nil && row.Approval.RequestID == id {
			rows = append(rows, string(row.Approval.Kind)+":"+row.Approval.Transition)
		}
	}
	return rows
}

// awaitAudit waits for want to appear among id's audit rows (the flusher
// writes them asynchronously) and returns the rows.
func awaitAudit(t *testing.T, path, id, want string) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows := auditTransitions(t, path, id)
		if slices.Contains(rows, want) {
			return rows
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit rows for %s: %v; want %q", id, rows, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func countRow(rows []string, want string) int {
	n := 0
	for _, r := range rows {
		if r == want {
			n++
		}
	}
	return n
}

func TestLocalSignerV2_TransferAndGrant(t *testing.T) {
	master, _ := generateGateKeyPair(t)
	fps := map[string]string{"h1": localFP("h1"), "h2": localFP("h2"), "h3": localFP("h3")}
	// h1 and h2 are registered for transfer; h3 is not.
	reg, err := signerkit.LoadXferRegistry(filepath.Join(t.TempDir(), "xfer.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"h1", "h2"} {
		box, err := xfer.GenerateBoxKey()
		if err != nil {
			t.Fatal(err)
		}
		id, err := xfer.GenerateIDKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Register(fps[alias], alias, box.PublicText(), id.PublicText()); err != nil {
			t.Fatal(err)
		}
	}
	n := newScriptedNotifier(func(lifecycle.Notification) string { return ap.VoteApprove })
	stack := startApprovalStack(t, master, stackOptions{backend: signerkit.StubBackend{}, notifier: n, attach: n.bind, detach: n.close, xfer: reg})
	t.Cleanup(stack.cleanup)

	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"h1", "h2", "h3"} {
		if err := servers.Add(alias, registry.Entry{Host: "127.0.0.1", Port: closedPort(t), User: "ops", Fingerprint: fps[alias], AddedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := generateStandaloneSSHKey(t)
	runner := syncRunner(servers, stack.socket, &sshpkg.Client{KeyPath: key, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 3 * time.Second})
	engine, err := stack.runtime.Current()
	if err != nil {
		t.Fatal(err)
	}
	principal := fmt.Sprintf("local-uid:%d", os.Geteuid())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Run("transfer between registered servers goes through Claim", func(t *testing.T) {
		out, err := runner.Transfer(ctx, tools.TransferInput{SrcAlias: "h1", SrcPath: "/etc/app/secret", DestAlias: "h2", DestPath: "/etc/app/secret", Reason: "move the secret"})
		if err == nil || out.Denial != nil || out.ApprovalStatus != "approved" || out.ExecutionStatus != "failed_not_started" || len(out.ExecutedOrdinals) != 0 ||
			!strings.Contains(err.Error(), "nothing was transferred") {
			t.Fatalf("Transfer = %+v, %v; want approved, minted, send leg not started", out.AdminExecution, err)
		}
		rows := awaitAudit(t, stack.auditPath, out.RequestID, "transfer:final_report{failed_not_started}")
		for _, want := range []string{"transfer:submitted", "transfer:decision", "transfer:mint{signatures}"} {
			if countRow(rows, want) != 1 {
				t.Errorf("audit %v; want one %q", rows, want)
			}
		}
		if countRow(rows, "transfer:final_report{failed_not_started}") != 1 {
			t.Errorf("audit %v; want one report", rows)
		}
		sum, err := engine.Get(principal, out.RequestID)
		if err != nil || sum.ExecutionStatus != ap.ExecutionFinal || sum.ExecutionClass != ap.ClassFailedNotStarted || len(sum.ExecutedOrdinals) != 0 {
			t.Errorf("signer view %s{%s} %v, %v; want the accepted failed_not_started report", sum.ExecutionStatus, sum.ExecutionClass, sum.ExecutedOrdinals, err)
		}
	})

	t.Run("transfer to a server not registered for transfer", func(t *testing.T) {
		cards, _, _ := n.seen()
		out, err := runner.Transfer(ctx, tools.TransferInput{SrcAlias: "h1", SrcPath: "/etc/app/secret", DestAlias: "h3", DestPath: "/etc/app/secret", Reason: "move the secret"})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictSignerIncompatible || out.Denial.Retryable || out.ApprovalStatus != "" ||
			len(out.ExecutedOrdinals) != 0 {
			t.Fatalf("Transfer = %+v, %v; want the typed refusal", out.AdminExecution, err)
		}
		for _, want := range []string{"refused this transfer request (invalid_request)", "h1 or h3 is not registered with it for transfer", "re-runs `sshgate xfer-register <alias>` on their machine for each of them"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err %q; want %q", err, want)
			}
		}
		if strings.Contains(err.Error(), string(ap.CodeLifecycleUnavailable)) {
			t.Errorf("err %q: the refusal reads as a transient signer fault", err)
		}
		awaitAudit(t, stack.auditPath, out.RequestID, "approval_submit_v2:refused{invalid_request}")
		if after, _, _ := n.seen(); after != cards {
			t.Errorf("%d new cards; want none", after-cards)
		}
		if _, err := engine.Get(principal, out.RequestID); err == nil {
			t.Error("the refused transfer has a record")
		}
	})

	t.Run("request_grant goes live and covers the next write", func(t *testing.T) {
		start := time.Now()
		out, err := runner.RequestGrant(ctx, tools.RequestGrantInput{Alias: "h1", Scope: "commands", Commands: []string{"systemctl restart app"}, DurationHours: 1, Reason: "restart loop"})
		if err != nil || out.Denial != nil || out.ApprovalStatus != "approved" || out.GrantID != out.RequestID || out.GrantID == "" {
			t.Fatalf("RequestGrant = %+v, %v", out, err)
		}
		if expiry := time.Unix(out.ExpiryUnix, 0); expiry.Before(start.Add(59*time.Minute)) || expiry.After(time.Now().Add(61*time.Minute)) {
			t.Errorf("expiry %v; want about an hour out", expiry)
		}
		rows := awaitAudit(t, stack.auditPath, out.RequestID, "standing_grant:decision")
		for _, unwanted := range []string{"standing_grant:mint{signatures}"} {
			if slices.Contains(rows, unwanted) {
				t.Errorf("audit %v holds %q: a grant mints nothing", rows, unwanted)
			}
		}
		listed, err := runner.ListGrants(ctx, tools.ListGrantsInput{})
		if err != nil || !slices.ContainsFunc(listed.Grants, func(g signpkg.GrantInfo) bool { return g.GrantID == out.GrantID && g.Alias == "h1" }) {
			t.Errorf("list_grants = %+v, %v; want grant %s on h1", listed, err, out.GrantID)
		}
		covered, err := runner.Run(ctx, tools.RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "covered by the grant"})
		if covered.AuthMode != "grant:"+out.GrantID || covered.ApprovalStatus != "approved" || covered.ExecutionStatus != "failed_not_started" {
			t.Errorf("covered write = auth_mode %q approval %q execution %q (%v); want it approved by the grant", covered.AuthMode, covered.ApprovalStatus, covered.ExecutionStatus, err)
		}
	})
	if _, _, errs := n.seen(); len(errs) != 0 {
		t.Errorf("scripted notifier: %v", errs)
	}
}
