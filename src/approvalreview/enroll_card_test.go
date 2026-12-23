package approvalreview

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// TestEnrollCutsWarningsBeforeNames: a name that is cut stands nowhere else on
// the card, a repeated warning does.
func TestEnrollCutsWarningsBeforeNames(t *testing.T) {
	t.Parallel()
	var old []approvalplan.ServerEntry
	var req approvalplan.EnrollServers
	add := func(i int, key string) {
		e := longEntry(i, 1)
		e.Name, e.Account, e.Fingerprints = e.Name[:30], "deploy", []string{hostKey(key + e.Name)}
		req.Servers = append(req.Servers, approvalplan.EnrollServer{ServerEntry: e})
	}
	const changed = 10
	for i := range approvalplan.MaxEnrollServers {
		if i < changed {
			add(i, "old")
			old = append(old, req.Servers[i].ServerEntry)
			req.Servers = req.Servers[:i]
		}
		add(i, "new")
	}
	v, err := BuildView(mustSnapshot(t, enrollPlan(t, listOf(true, old...), req, nil, nil, nil)), unusedAssist())
	if err != nil {
		t.Fatal(err)
	}
	head, last := strings.Join(v.Headlines, "\n"), strings.Join(v.Closing, "\n")
	for _, line := range req.Servers[changed:] {
		if !strings.Contains(head, line.Name+" (deploy)") {
			t.Fatalf("%s is cut, and the last lines are\n%s", line.Name, last)
		}
	}
	if !strings.Contains(last, " at the top of this card.") {
		t.Fatalf("nothing had to be cut:\n%s", last)
	}
}
