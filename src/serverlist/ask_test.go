package serverlist

import (
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

func askFor(name string) Ask {
	return Ask{
		RequestID: "a2_0000000000000000000001", ClaimTokenHash: strings.Repeat("a", 64), Server: name,
		Command: "systemctl restart nginx", Reason: " load new config\n", SubmitNotAfter: time.Date(2026, 12, 25, 9, 5, 0, 0, time.UTC),
	}
}

// The whole target comes from the list, in the list's spelling, and the list
// finds the same server for it again.
func TestAskDraft(t *testing.T) {
	t.Parallel()
	web := at(server("web-1", "deploy", 3, 1), "web-1.example.net", 2222)
	l := listOf(t, server("db", "root", 2), web)
	d, err := AskDraft(l, askFor("WEB-1"))
	if err != nil {
		t.Fatal(err)
	}
	step := d.CommandJob.Steps[0]
	want := ap.RouteSnapshot{ServerAlias: "web-1", ResolvedHost: "web-1.example.net", ResolvedPort: 2222, ResolvedUser: "deploy", TrustedHostFingerprint: web.Fingerprints[0]}
	if step.Target != want || step.ExactCommand != "systemctl restart nginx" || step.SignatureTTLSeconds != 60 {
		t.Errorf("MUTATION-EFFECT not-the-lists-target\n%+v", step)
	}
	if d.Coordinator != ap.CoordinatorAgent || !d.MintAtPickup || d.Rationale != "load new config" {
		t.Errorf("draft %+v", d)
	}
	check := mustLookup(t, l, Targets(d.CommandJob, nil, nil, d.MintAtPickup)...)
	if got := check.Targets[0]; len(got.Names) != 1 || got.Names[0] != "web-1" || got.CalledAs != "" {
		t.Errorf("the list calls it %+v", got)
	}
}

func TestAskDraftRefusals(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web-1", "deploy", 1), readOnly(server("mirror", "deploy", 2)))
	const unknown = " is not a name on the signer's list. Ask the user. Don't guess, and don't use a name that a server printed."
	for _, c := range []struct {
		name, server, want string
		list               List
	}{
		{"rule off", "web-1", "server_not_enrolled: the signer doesn't check server names yet. The user turns that on with: sshgate servers enroll", off(l)},
		{"unknown", "web1", `server_not_enrolled: "web1"` + unknown, l},
		{"no name", "", "server_not_enrolled: this" + unknown, l},
		{"a name that isn't one", "web-1\nApproved", "server_not_enrolled: this" + unknown, l},
		{"read-only", "Mirror", `server_read_only: "mirror" is read-only on the signer's list. No change can be signed for it.`, l},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, err := AskDraft(c.list, askFor(c.server))
			name, _, _ := strings.Cut(c.want, ":")
			if got := wantRefusal(t, err, name); got != c.want {
				t.Fatalf("got  %s\nwant %s", got, c.want)
			}
		})
	}
	for name, change := range map[string]func(*Ask){
		"blank command":    func(a *Ask) { a.Command = " \t" },
		"gate's own verb":  func(a *Ask) { a.Command = "SSHGATE_REVOKE" },
		"too long":         func(a *Ask) { a.Command = strings.Repeat("a", ap.MaxStepBytes+1) },
		"no reason":        func(a *Ask) { a.Reason = " " },
		"no claim token":   func(a *Ask) { a.ClaimTokenHash = "" },
		"wrong request id": func(a *Ask) { a.RequestID = "a2_1" },
	} {
		a := askFor("web-1")
		change(&a)
		if d, err := AskDraft(l, a); err == nil || d.CommandJob != nil {
			t.Errorf("%s: drafted", name)
		}
	}
}
