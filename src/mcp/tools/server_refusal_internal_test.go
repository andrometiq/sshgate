package tools

import (
	"context"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
)

func TestRefusalDenial(t *testing.T) {
	t.Parallel()
	for message, class := range map[string]string{
		ap.RefusalNotEnrolled + ": web-1 is not on the list.": VerdictServerNotEnrolled,
		ap.RefusalNameMismatch + ": web-1 is another.":        VerdictServerNameMismatch,
		ap.RefuseListChanged().Error():                        VerdictApprovalCanceled,
		ap.RefuseListUnusable().Error():                       VerdictSignerUnreachable,
		ap.RefuseClientTooOld().Error():                       VerdictSignerIncompatible,
		// No tool can enroll, so a refused enrollment has no class for an agent.
		ap.RefusalEnroll + ": a card holds 1 to 32 servers.": "",
		ap.RefusalNotEnrolled:                                "",
		"bad draft: " + ap.RefusalNotEnrolled + ": web-1.":   "",
		"": "",
	} {
		got := ""
		if d := refusalDenial(message); d != nil {
			got = d.VerdictClass
		}
		if got != class {
			if class == VerdictServerNameMismatch && got == VerdictServerNotEnrolled {
				t.Log("MUTATION-EFFECT client-mismatch-advises-enroll")
			}
			t.Errorf("%q: class %q; want %q", message, got, class)
		}
	}
}

// A network read is signed by the older request, whose refusal has no v2 code.
func TestNetworkReadRefusal(t *testing.T) {
	r, s, ssh := networkRunner(t, false, networkCap(false, false))
	refusal := &ap.Refusal{Name: ap.RefusalNotEnrolled, Text: "test is not on the signer's list."}
	s.err = refusal
	out, err := r.Run(context.Background(), networkInput())
	if networkVerdict(out) != VerdictServerNotEnrolled || err == nil || err.Error() != "tools: "+refusal.Text || len(ssh.calls) != 0 {
		t.Fatalf("%+v, %v, ssh %v", out, err, ssh.calls)
	}
}

// The executor passes on no more than the code, so the hint says where to look.
func TestAsyncRefusalHint(t *testing.T) {
	t.Parallel()
	const want = "The signer refused this request and nothing ran. A server in it may be missing from the signer's list. Ask the user to run: sshgate servers check"
	job := func(kind string, code ap.Code, hint string) executorwire.Job {
		return executorwire.Job{RequestID: "r", Outcome: &ap.JobOutcome{Kind: kind, Code: code}, Hint: hint}
	}
	for _, c := range []struct {
		name string
		job  executorwire.Job
		want string
	}{
		{"refused", job(ap.OutcomeJobError, ap.CodeInvalidRequest, ""), want},
		{"the executor's own hint stays", job(ap.OutcomeJobError, ap.CodeInvalidRequest, "own"), "own"},
		{"another code", job(ap.OutcomeJobError, ap.CodeRequestTooLarge, ""), ""},
		{"no code", job(ap.OutcomeJobError, "", ""), ""},
		{"denied", job(ap.OutcomeDenied, "", ""), ""},
		{"no outcome", executorwire.Job{RequestID: "r"}, ""},
	} {
		if got := renderExecutorJob(c.job).Hint; got != c.want {
			t.Errorf("%s: hint %q; want %q", c.name, got, c.want)
		}
	}
}

func TestRevokeGuideNamesList(t *testing.T) {
	t.Parallel()
	for _, readOnly := range []bool{false, true} {
		guide := RevokeGuide(RevokeGuideInput{Alias: "web", Host: "h", User: "u", ReadOnly: readOnly})
		step := "STEP 3: if the signer has a server list, take the server off it: /servers in Telegram, or the servers page. " +
			"Leave it there if you will add the server again: then the card tells you if its host key is different."
		flat := strings.Join(strings.Fields(guide), " ")
		at := strings.Index(flat, step)
		if at < strings.Index(flat, "STEP 2 ") || at > strings.Index(flat, "NOTE (Tier-") || at < 0 {
			t.Errorf("read-only %v: step 3 is missing or out of place:\n%s", readOnly, guide)
		}
	}
}
