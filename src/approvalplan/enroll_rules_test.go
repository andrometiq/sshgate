package approvalplan_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// TestRulesFreezeIntoPlans: whatever the rules of the server list work out, a
// plan can hold. Otherwise a card would fail for a server that they accept.
func TestRulesFreezeIntoPlans(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	fingerprint := func(n int) string { return "SHA256:" + strings.Repeat(string(rune('a'+n)), 43) }
	entry := func() ap.ServerEntry {
		e := ap.ServerEntry{
			Name:    []string{"web-1", "WEB-1", "web1", "db", "Db", "staging"}[r.IntN(6)],
			Account: []string{"deploy", "root"}[r.IntN(2)], ReadOnly: r.IntN(4) == 0, Host: "host", Port: 22 + r.IntN(2),
		}
		for range 1 + r.IntN(2) {
			e.Fingerprints = append(e.Fingerprints, fingerprint(r.IntN(5)))
		}
		slices.Sort(e.Fingerprints)
		e.Fingerprints = slices.Compact(e.Fingerprints)
		return e
	}
	pair := func() (box, id string) { n := r.IntN(2); return fmt.Sprintf("box AA%d", n), fmt.Sprintf("id AA%d", n) }

	cards, checks := 0, 0
	seen := map[string]bool{}
	for range 4000 {
		l := serverlist.List{On: r.IntN(2) == 0}
		for range r.IntN(5) {
			next := serverlist.List{On: l.On, Entries: append(slices.Clone(l.Entries), entry())}
			slices.SortFunc(next.Entries, func(a, b ap.ServerEntry) int {
				return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			})
			if next.Validate() == nil {
				l = next
			}
		}
		stored := map[serverlist.XferSlot]serverlist.XferKeys{}
		for range r.IntN(8) {
			box, id := pair()
			slot := serverlist.XferSlot{Fingerprint: fingerprint(r.IntN(5)), Account: []string{"", "deploy", "root"}[r.IntN(3)]}
			stored[slot] = serverlist.XferKeys{Label: []string{"", "web-1", "old name", "db"}[r.IntN(4)], BoxPub: box, IDPub: id}
		}
		keys := func(fp, account string) (serverlist.XferKeys, bool) {
			k, ok := stored[serverlist.XferSlot{Fingerprint: fp, Account: account}]
			return k, ok
		}

		d := st.EnrollDraft(st.ID(1), st.T0, r.IntN(2) == 0)
		for range 1 + r.IntN(3) {
			line := ap.EnrollServer{ServerEntry: entry()}
			if !line.ReadOnly && r.IntN(3) == 0 {
				line.BoxPub, line.IDPub = pair()
			}
			d.EnrollServers.Servers = append(d.EnrollServers.Servers, line)
		}
		target := func() serverlist.Target {
			return serverlist.Target{Name: []string{"web-1", "a;b", "db"}[r.IntN(3)], Account: "root", Fingerprint: fingerprint(r.IntN(5))}
		}
		card, _, err := serverlist.Enroll(l, *d.EnrollServers, keys, []serverlist.Target{target(), target()},
			[]serverlist.OpenRecord{{Grant: r.IntN(2) == 0, Targets: []serverlist.Target{target()}}})
		if err == nil {
			cards++
			for _, line := range card.Servers {
				seen[line.Effect.XferKeys] = true
				for _, change := range line.Effect.Changes {
					seen[change] = true
				}
			}
			in := ap.FreezeInputs{RequesterPrincipal: st.PrincipalA, Now: st.T0, Validity: ap.ValidityMin, EnrollServers: &card}
			p, err := ap.FreezeDraft(d, in)
			if err != nil {
				t.Fatalf("%v\nlist %+v\ndraft %+v\ncard %+v", err, l, d.EnrollServers, card)
			}
			cmd := st.SubmitOf(d, st.PrincipalA, st.T0, ap.ValidityMin)
			cmd.Plan = p
			if _, ans := ap.Apply(nil, cmd, ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings}); !ans.Changed {
				t.Fatalf("submit %+v", ans)
			}
		} else if refusal := (*ap.Refusal)(nil); !errors.As(err, &refusal) {
			t.Fatal(err)
		}

		route := st.Route("web-1")
		route.TrustedHostFingerprint, route.ResolvedUser = fingerprint(r.IntN(5)), "root"
		job := st.AtPickup(st.JobDraft(st.ID(2), ap.CoordinatorExecutor, st.T0, st.Write("true", 60), st.Read("uptime"), st.Write("false", 60)))
		if r.IntN(3) == 0 {
			revoke := st.StepSpec{Route: ap.RouteSignedAdmin, Command: "SSHGATE_REVOKE", TTL: 60, Alias: "web-1"}
			job = st.AtPickup(st.JobDraft(st.ID(2), ap.CoordinatorExecutor, st.T0, revoke))
		}
		for i := range job.CommandJob.Steps {
			step := &job.CommandJob.Steps[i]
			step.Target, step.RegistryEntryDigest = route, route.Digest()
		}
		check, err := serverlist.Lookup(l, serverlist.Targets(job.CommandJob, nil, nil, true))
		if err != nil || check == nil {
			continue
		}
		checks++
		if _, err := ap.FreezeDraft(job, ap.FreezeInputs{RequesterPrincipal: st.PrincipalA, Now: st.T0, Validity: ap.ValidityMin, ServerCheck: check}); err != nil {
			t.Fatalf("%v\ncheck %+v", err, check)
		}
	}
	for _, want := range []string{
		ap.ChangeNew, ap.ChangeSame, ap.ChangeHostKey, ap.ChangeRenamed, ap.ChangeHostKeys, ap.ChangeAccount,
		ap.ChangeNowWrites, ap.ChangeNowReadOnly, ap.ChangeAddress, ap.XferAdds, ap.XferReplaces, ap.XferUses, ap.XferDrops,
	} {
		if !seen[want] {
			t.Errorf("no card had %q", want)
		}
	}
	if cards < 500 || checks < 200 {
		t.Errorf("%d cards and %d checks: too few to show anything", cards, checks)
	}
}
