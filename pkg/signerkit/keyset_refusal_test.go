package signerkit

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

const (
	keysetTestKeyA = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	keysetTestKeyB = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
	keysetTestAdd  = "SSHGATE_KEYSET seq=0 from=" + keysetTestKeyA + " to=" + keysetTestKeyA + "," + keysetTestKeyB
)

// keysetVerbs are commands that no SSHGATE_SIG envelope may ever hold.
var keysetVerbs = []string{keysetTestAdd, "SSHGATE_KEYSET", "SSHGATE_KEYSET x", "SSHGATE_KEYSET_STATUS", "SSHGATE_KEYSET\tx"}

func TestLegacySignRefusesKeyset(t *testing.T) {
	const id = "keyset"
	request := func(cmds ...string) (string, signRespGolden, string) {
		t.Helper()
		mock := NewMockBackend()
		d, _ := goldenSignDaemon(t, mock)
		mock.Approve(id, "operator")
		commands := make([]map[string]any, len(cmds))
		for i, cmd := range cmds {
			commands[i] = map[string]any{"server": "prod", "cmd": cmd, "ttl_seconds": 60, "host": goldenHostFP}
		}
		body, err := json.Marshal(map[string]any{"kind": "sign", "request_id": id, "commands": commands})
		if err != nil {
			t.Fatal(err)
		}
		raw := driveGolden(t, d, string(body))
		var resp signRespGolden
		var detail struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(raw), &detail); err != nil {
			t.Fatal(err)
		}
		return raw, resp, detail.Error
	}
	for _, verb := range keysetVerbs {
		for _, cmds := range [][]string{{verb}, {"uptime", verb}} {
			raw, resp, detail := request(cmds...)
			if resp.Status != "error" || len(resp.Signatures) != 0 || strings.Contains(raw, "SSHGATE_SIG:") {
				t.Errorf("%q: response %s", cmds, raw)
			}
			// The refusal comes before any prompt, and names the verb.
			if want := fmt.Sprintf("commands[%d] is a key set verb", len(cmds)-1); !strings.HasPrefix(detail, want) {
				t.Errorf("%q: error %q, want it to start with %q", cmds, detail, want)
			}
		}
	}
	// The same request is signed when it holds an ordinary command.
	if raw, resp, _ := request("uptime"); resp.Status != "approved" || len(resp.Signatures) != 1 {
		t.Fatalf("control request: %s", raw)
	}
}

// TestCommandSigningRefusesKeysetVerb calls every function that mints command
// envelopes. The pickup half holds until a pickup is given its key set line.
func TestCommandSigningRefusesKeysetVerb(t *testing.T) {
	t.Parallel()
	key, _ := goldenSignerKey()
	signer := &countingApprovalSigner{Signer: key}
	svc, err := New(Config{Signer: signer, Backend: NewMockBackend(), Audit: mustMemAudit(t)})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(goldenNowUnix, 0)
	for _, verb := range keysetVerbs {
		for _, cmds := range [][]string{{verb}, {"uptime", verb}, {verb, "uptime"}} {
			var local []signRequestCmd
			var hosted []HostedSignCommand
			for _, cmd := range cmds {
				local = append(local, signRequestCmd{Cmd: cmd, Host: goldenHostFP, User: "deploy", TTLSec: 60})
				hosted = append(hosted, HostedSignCommand{Cmd: cmd, HostKeyFP: goldenHostFP, User: "deploy", TTLSeconds: 60})
			}
			for name, sign := range map[string]func() (int, error){
				"signAll":              func() (int, error) { s, err := svc.daemon.signAll(local); return len(s), err },
				"signAtV":              func() (int, error) { s, err := svc.daemon.signAtV(local, at.Unix(), false); return len(s), err },
				"signAtV pickup":       func() (int, error) { s, err := svc.daemon.signAtV(local, at.Unix(), true); return len(s), err },
				"SignApproved":         func() (int, error) { s, err := svc.SignApproved(hosted, at); return len(s), err },
				"SignApprovedV":        func() (int, error) { s, err := svc.SignApprovedV(hosted, at, false); return len(s), err },
				"SignApprovedV pickup": func() (int, error) { s, err := svc.SignApprovedV(hosted, at, true); return len(s), err },
			} {
				if n, err := sign(); err != errKeysetVerb || n != 0 {
					t.Errorf("%s(%q) = %d signatures, %v", name, cmds, n, err)
				}
			}
		}
	}
	if signer.calls != 0 {
		t.Errorf("the key signed %d times", signer.calls)
	}
	if _, err := svc.SignApprovedV([]HostedSignCommand{{Cmd: "uptime", HostKeyFP: goldenHostFP, User: "deploy", TTLSeconds: 60}}, at, true); err != nil || signer.calls != 1 {
		t.Fatalf("control command: %v after %d calls", err, signer.calls)
	}
}

func mustMemAudit(t *testing.T) *AuditLog {
	t.Helper()
	audit, err := NewMemAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	return audit
}

// TestApprovedKeysetRecordIsNotSignedAsCommand takes key set records through
// submit, a human approval and the claim: nothing is signed.
func TestApprovedKeysetRecordIsNotSignedAsCommand(t *testing.T) {
	t.Parallel()
	step := st.StepSpec{Route: ap.RouteSignedAdmin, Command: keysetTestAdd, TTL: 300, Alias: "web-1"}
	for _, n := range []int{1, 2} {
		draft := approvalDispatchDraft(st.ID(1), ap.CoordinatorInProcessSync, st.T0, slices.Repeat([]st.StepSpec{step}, n)...)
		draft.MintAtPickup, draft.CommandJob.StopPolicy = true, ap.StopNever
		h := newSLCHarness(t, st.T0, nil, nil)
		summary := h.seedApprovedRecord(t, draft, "aaaaaaaaaaaa", 0)
		raw, resp := h.claimSocket(t, draft.RequestID, summary.PlanHash)
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimMaterializationError || resp.Claim.Reason != ap.MintReasonSigningFailed || len(resp.Claim.Signatures) != 0 {
			t.Errorf("%d steps: claim = %s", n, raw)
		}
		if h.signer.calls != 0 {
			t.Errorf("%d steps: the key signed %d times", n, h.signer.calls)
		}
	}
}
