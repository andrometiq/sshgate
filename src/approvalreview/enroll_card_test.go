package approvalreview

import (
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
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

// TestEnrollSaysWhatElseEnds: the names that a line has no room for are counted.
func TestEnrollSaysWhatElseEnds(t *testing.T) {
	t.Parallel()
	var open []serverlist.OpenRecord
	for i := range 12 {
		name := longName(i)[:4]
		open = append(open, serverlist.OpenRecord{Grant: true, Targets: []serverlist.Target{{Name: name, Account: "a", Fingerprint: hostKey(name)}}})
	}
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(false), turnOn(lines(entry("web-1", "a", hostKey("web-1")))), nil, nil, open)), unusedAssist())
	if want := "⚠️ ENDS 12 live grants: s00n, s01n, s02n, s03n, s04n, s05n, s06n, s07n, s08n, s09n and 2 more."; !slices.Contains(r.view.Headlines, want) {
		t.Errorf("no line %q:\n%s", want, strings.Join(r.view.Headlines, "\n"))
	}
}

// TestEnrollNamesWhatIsMisnamed: turning the checks on also stops requests that
// use a listed server's name for another one. Enrolling doesn't help there.
func TestEnrollNamesWhatIsMisnamed(t *testing.T) {
	t.Parallel()
	recent := []serverlist.Target{
		{Name: "web", Account: "root", Fingerprint: hostKey("db")},
		{Name: "old-db", Account: "root", Fingerprint: hostKey("old-db")},
	}
	req := turnOn(lines(entry("web", "root", hostKey("web")), entry("db", "root", hostKey("db"))))
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(false), req, nil, recent, nil)), unusedAssist())
	for _, want := range []string{
		`⚠️ These will stop working until you enroll them: "old-db".`,
		`⚠️ Recent requests used these names for other servers than your list does. If a machine still does, rename them there, or its requests are refused: "web".`,
	} {
		if !slices.Contains(r.view.Headlines, want) {
			t.Errorf("no line %q:\n%s", want, strings.Join(r.view.Headlines, "\n"))
		}
	}
}

// TestEnrollLookAlikesOnOneCard: the first card is where most names enter the list.
func TestEnrollLookAlikesOnOneCard(t *testing.T) {
	t.Parallel()
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true), lines(entry("production", "a", hostKey("a")), entry("productlon", "a", hostKey("b"))), nil, nil, nil)), unusedAssist())
	for _, want := range []string{
		"⚠️ LOOKS LIKE productlon: production (a). Check the spelling.",
		"⚠️ LOOKS LIKE production: productlon (a). Check the spelling.",
	} {
		if !slices.Contains(r.view.Headlines, want) {
			t.Errorf("no line %q:\n%s", want, strings.Join(r.view.Headlines, "\n"))
		}
	}
}
