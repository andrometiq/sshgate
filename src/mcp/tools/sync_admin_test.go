package tools_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// The admin tools' dispatch outcomes (spec A13b, signature leak closed on
// every signed path): a rejected exec request ran nothing and leaks no
// signature or payload into the error or the output; an SSH loss after start
// is indeterminate with the executed mask [1]. Each is reported once.
func TestAdminTools_DispatchOutcomes(t *testing.T) {
	t.Parallel()
	type call func(fx *syncFixture) (any, tools.AdminExecution, error)
	revoke := func(fx *syncFixture) (any, tools.AdminExecution, error) {
		out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
		return out, out.AdminExecution, err
	}
	update := func(fx *syncFixture) (any, tools.AdminExecution, error) {
		out, err := fx.runner.UpdateGate(context.Background(), updateInput())
		return out, out.AdminExecution, err
	}
	for _, tool := range []struct {
		name string
		fix  func(t *testing.T) *syncFixture
		call call
	}{
		{"revoke_server", func(t *testing.T) *syncFixture { fx, _ := revokeFixture(t); return fx }, revoke},
		{"update_gate", func(t *testing.T) *syncFixture { fx, _, _, _ := updateFixture(t); return fx }, update},
	} {
		for _, tc := range []struct {
			name     string
			err      *gatessh.PhasedError
			status   string
			executed []int
		}{
			{"exec request rejected", &gatessh.PhasedError{Class: "failed_not_started", Phase: "exec", Detail: "exec request rejected"}, "failed_not_started", []int{}},
			{"channel lost after start", &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "channel closed"}, "indeterminate", []int{1}},
		} {
			t.Run(tool.name+"/"+tc.name, func(t *testing.T) {
				fx := tool.fix(t)
				fx.phased.stdout, fx.phased.exit, fx.phased.err = "", -1, tc.err
				out, ex, err := tool.call(fx)
				rep := fx.approvals.reports
				if err == nil || ex.ExecutionStatus != tc.status || !slices.Equal(ex.ExecutedOrdinals, tc.executed) || fx.phased.count() != 1 ||
					len(rep) != 1 || string(rep[0].Class) != tc.status {
					t.Fatalf("%s = %+v, %v; reports %+v", tool.name, out, err, rep)
				}
				body, jerr := json.Marshal(out)
				if jerr != nil {
					t.Fatal(jerr)
				}
				sig, payload, _ := strings.Cut(strings.TrimPrefix(fx.approvals.signatures[0], "SSHGATE_SIG:"), ":")
				for _, text := range []string{err.Error(), string(body)} {
					if strings.Contains(text, "SSHGATE_SIG:") || strings.Contains(text, sig) || strings.Contains(text, payload) {
						t.Fatalf("signature material leaked: %q", text)
					}
				}
				if tc.status == "indeterminate" && (ex.Denial == nil || ex.Denial.VerdictClass != tools.VerdictExecutionIndeterminate ||
					strings.Contains(strings.ToLower(err.Error()), "retry")) {
					t.Fatalf("indeterminate ending = %+v, %v", ex.Denial, err)
				}
			})
		}
	}
}
