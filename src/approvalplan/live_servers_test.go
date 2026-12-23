package approvalplan_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// TestLiveUsesListNames: the live list names a checked server as the signer's
// list does. Otherwise an operator who revokes "staging" ends something on
// production.
func TestLiveUsesListNames(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	job := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.StepSpec{Route: ap.RouteSignedWrite, Command: "w", TTL: 60, Alias: "staging"})
	r.approve(job)
	transfer, _ := submitTransfer(t, r, st.ID(2), true)
	r.approve(transfer)
	grant := r.grant(st.ID(3), st.PrincipalA, time.Hour)

	production := ap.CheckedServer{Names: []string{"production"}, CalledAs: "staging"}
	backup := ap.CheckedServer{Names: []string{"backup-1", "backup-1-root"}}
	for name, c := range map[string]struct {
		key      string
		targets  []ap.CheckedServer
		aliases  []string
		headline string
	}{
		"job":     {job, []ap.CheckedServer{production}, []string{"production"}, "w"},
		"removal": {job, []ap.CheckedServer{{CalledAs: "old-web"}}, []string{"not on your list: old-web"}, "w"},
		"transfer": {transfer, []ap.CheckedServer{production, backup}, []string{"production", "backup-1", "backup-1-root"},
			"production:/etc/app/src.key -> backup-1,backup-1-root:/etc/app/dst.key"},
		"grant": {grant, []ap.CheckedServer{production}, []string{"production"}, "scope: all"},
	} {
		rec := r.rec(c.key)
		if live, ok := ap.LiveEntry(rec, r.now(), r.s.Settings, true); !ok || slices.Equal(live.Aliases, c.aliases) {
			t.Fatalf("%s without a check: %+v, %v", name, live, ok)
		}
		payload := *rec.Payload
		payload.Plan.ServerCheck = &ap.ServerCheck{Targets: c.targets, Digest: strings.Repeat("a", 64)}
		rec.Payload = &payload
		live, ok := ap.LiveEntry(rec, r.now(), r.s.Settings, true)
		if !ok || !slices.Equal(live.Aliases, c.aliases) || live.Headline != c.headline {
			t.Errorf("%s: %q, %q; want %q, %q", name, live.Aliases, live.Headline, c.aliases, c.headline)
		}
	}
}
