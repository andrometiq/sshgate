package approvalreview

import (
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

func bringing(line approvalplan.EnrollServers, label string) approvalplan.EnrollServers {
	pair := xferPair(label)
	line.Servers[0].BoxPub, line.Servers[0].IDPub = pair.BoxPub, pair.IDPub
	return line
}

func readOnlyEntry(e approvalplan.ServerEntry) approvalplan.ServerEntry { e.ReadOnly = true; return e }

// TestEnrollSaysWhatHappensToXferKeys: a card for two accounts of one machine
// says of each what happens to its own transfer keys, and has a pair checked on
// the account that it belongs to.
func TestEnrollSaysWhatHappensToXferKeys(t *testing.T) {
	t.Parallel()
	a, b := hostKey("a"), hostKey("b")
	production, scratch := entry("production", "root", a, b), entry("scratch", "deploy", a, b)
	both := []approvalplan.ServerEntry{production, scratch}
	with := func(req approvalplan.EnrollServers, other approvalplan.ServerEntry) approvalplan.EnrollServers {
		req.Servers = append(req.Servers, lines(other).Servers...)
		return req
	}
	const other = `Other transfer keys, registered earlier as "scratch" without an account, are deleted.`
	for name, test := range map[string]struct {
		list     []approvalplan.ServerEntry
		req      approvalplan.EnrollServers
		keys     keyring
		warnings []string
		notes    []string // in the part of scratch
		checked  []string // accounts that a person runs genkeys as
		same     bool     // scratch stands under NO CHANGE
	}{
		"one brings keys, the other has some": {
			list: both, req: with(bringing(lines(scratch), "new"), production), keys: keyring{slot(a, "root"): xferPair("p"), slot(b, "root"): xferPair("p")},
			warnings: []string{"⚠️ ADDS transfer keys for scratch."}, checked: []string{"deploy"},
		},
		"both have one registered earlier": {
			req: lines(scratch, production), keys: keyring{slot(a, ""): xferPair("scratch"), slot(b, ""): xferPair("production")},
			notes: []string{"USES the transfer keys registered earlier for scratch."}, checked: []string{"root", "deploy"},
		},
		"one drops its own": {
			list: both, req: lines(scratch, production), keys: keyring{slot(a, "deploy"): xferPair("1"), slot(b, "deploy"): xferPair("2"), slot(a, "root"): xferPair("p"), slot(b, "root"): xferPair("p")},
			warnings: []string{"⚠️ DROPS the transfer keys of scratch: the signer has different pairs for it. Then run: sshgate xfer-rotate scratch"},
		},
		"own ones are settled, another goes": {
			list: both, req: with(bringing(lines(production), "new"), scratch),
			keys:     keyring{slot(a, "deploy"): xferPair("1"), slot(b, "deploy"): xferPair("1"), slot(a, ""): xferPair("scratch")},
			warnings: []string{"⚠️ ADDS transfer keys for production."}, notes: []string{other}, checked: []string{"root"},
		},
		"own ones are settled": {
			list: both, req: with(bringing(lines(production), "new"), scratch), keys: keyring{slot(a, "deploy"): xferPair("1"), slot(b, "deploy"): xferPair("1")},
			warnings: []string{"⚠️ ADDS transfer keys for production."}, checked: []string{"root"}, same: true,
		},
		"replaces its own, and another goes": {
			list: both, req: with(bringing(lines(scratch), "new"), production), keys: keyring{slot(a, "deploy"): xferPair("1"), slot(b, ""): xferPair("scratch")},
			warnings: []string{"⚠️ REPLACES the transfer keys of scratch."}, notes: []string{other}, checked: []string{"deploy"},
		},
		"read-only": {
			req: lines(readOnlyEntry(scratch), production), keys: keyring{slot(a, "deploy"): xferPair("1"), slot(b, ""): xferPair("scratch")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, test.list...), test.req, test.keys, nil, nil)), unusedAssist())
			checkTelegramShape(t, r)
			var got []string
			for _, line := range r.view.Headlines {
				if strings.Contains(line, "transfer keys") && strings.HasPrefix(line, "⚠️ ") {
					got = append(got, line)
				}
			}
			if !slices.Equal(got, test.warnings) {
				t.Errorf("the card warns\n%s", strings.Join(got, "\n"))
			}
			i := slices.IndexFunc(r.view.Items, func(item Item) bool { return strings.HasSuffix(item.Heading, ": scratch") })
			part := r.view.Items[i].Notes
			for _, note := range test.notes {
				if !slices.Contains(part, note) {
					t.Errorf("the part lacks %q:\n%s", note, strings.Join(part, "\n"))
				}
			}
			if slices.Contains(part, other) != slices.Contains(test.notes, other) {
				t.Errorf("the part on another pair that goes:\n%s", strings.Join(part, "\n"))
			}
			all := strings.Join(append(slices.Clone(r.parts), r.ready), "\n")
			if got := strings.Contains(all, "NO CHANGE: scratch"); got != test.same {
				t.Errorf("MUTATION-EFFECT card-marks-xfer-changed-no-change\nNO CHANGE: %v", got)
			}
			for _, account := range []string{"root", "deploy"} {
				if strings.Contains(all, "On the same console, as "+account+", run: ~/.sshgate-gate/gate genkeys") != slices.Contains(test.checked, account) {
					t.Errorf("checked as %s: %v", account, !slices.Contains(test.checked, account))
				}
			}
			if len(test.checked) == 0 && strings.Contains(all, "sshgate-xfer-") {
				t.Error("keys on the card without a check")
			}
		})
	}
}
