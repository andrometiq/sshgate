package approvalreview

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func bringing(line approvalplan.EnrollServers, pair serverlist.XferKeys) approvalplan.EnrollServers {
	line.Servers[0].BoxPub, line.Servers[0].IDPub = pair.BoxPub, pair.IDPub
	return line
}

func joined(cards ...approvalplan.EnrollServers) (all approvalplan.EnrollServers) {
	for _, card := range cards {
		all.Servers = append(all.Servers, card.Servers...)
	}
	return all
}

func readOnlyEntry(e approvalplan.ServerEntry) approvalplan.ServerEntry { e.ReadOnly = true; return e }

// TestEnrollNamesChangedXferKeys: a card names every server whose transfer keys
// change, also one that is not on it, and never says NO CHANGE for one. A pair
// is shown and checked only on the account that it belongs to.
func TestEnrollNamesChangedXferKeys(t *testing.T) {
	t.Parallel()
	a, b, c := hostKey("a"), hostKey("b"), hostKey("c")
	production, scratch := entry("production", "root", a, b), entry("scratch", "deploy", a, b)
	theirs, own := xferPair("production"), xferPair("scratch")
	checkAs := func(account string) string {
		return "On the same console, as " + account + ", run: ~/.sshgate-gate/gate genkeys"
	}
	for name, test := range map[string]struct {
		list    []approvalplan.ServerEntry
		req     approvalplan.EnrollServers
		keys    keyring
		want    []string // lines on the card, all of them warnings
		checked []string // accounts that a person runs genkeys as
	}{
		"a listed server loses its keys": {
			list: []approvalplan.ServerEntry{production}, req: bringing(lines(scratch), own), keys: keyring{a: theirs, b: theirs},
			want:    []string{"⚠️ REPLACES the transfer keys of production. The new ones come from scratch."},
			checked: []string{"deploy"},
		},
		"the same with both on the card": {
			list: []approvalplan.ServerEntry{production}, req: joined(bringing(lines(scratch), own), lines(production)), keys: keyring{a: theirs, b: theirs},
			want:    []string{"⚠️ REPLACES the transfer keys of production. The new ones come from scratch."},
			checked: []string{"deploy"},
		},
		"both lose their keys": {
			list: []approvalplan.ServerEntry{production, scratch}, req: bringing(lines(scratch), own), keys: keyring{a: theirs, b: theirs},
			want:    []string{"⚠️ REPLACES the transfer keys of production, scratch. The new ones come from scratch."},
			checked: []string{"deploy"},
		},
		"a listed server gets keys": {
			list: []approvalplan.ServerEntry{production}, req: bringing(lines(scratch), own),
			want:    []string{"⚠️ ADDS transfer keys for production. They come from scratch."},
			checked: []string{"deploy"},
		},
		"a listed server brings its first keys": {
			list: []approvalplan.ServerEntry{scratch}, req: bringing(lines(scratch), own),
			want: []string{"⚠️ ADDS transfer keys for scratch."}, checked: []string{"deploy"},
		},
		"a listed server loses its keys to a drop": {
			list: []approvalplan.ServerEntry{entry("production", "root", a)}, req: lines(scratch), keys: keyring{a: theirs, b: own},
			want: []string{"⚠️ DROPS the transfer keys of production, scratch: the host keys of scratch had different ones. Then run: sshgate xfer-rotate scratch"},
		},
		"a read-only server can't get new ones": {
			req: lines(readOnlyEntry(scratch)), keys: keyring{a: theirs, b: own},
			want: []string{"⚠️ DROPS the transfer keys of scratch: its host keys had different ones."},
		},
		"both on the first card, one has keys": {
			req: lines(scratch, production), keys: keyring{a: theirs},
			want:    []string{"⚠️ ADDS transfer keys for scratch. They come from production."},
			checked: []string{"root"},
		},
		"both on the first card, both have keys": {
			req: lines(scratch, production), keys: keyring{a: theirs, b: own},
			want: []string{
				"⚠️ DROPS the transfer keys of scratch: its host keys had different ones. Then run: sshgate xfer-rotate scratch",
				"⚠️ DROPS the transfer keys of production: its host keys had different ones. Then run: sshgate xfer-rotate production",
			},
		},
		"the other account is listed and has keys": {
			list: []approvalplan.ServerEntry{production}, req: lines(scratch), keys: keyring{a: theirs, b: theirs},
			want: []string{},
		},
		"the other account is listed with fewer host keys": {
			list: []approvalplan.ServerEntry{entry("production", "root", a)}, req: lines(scratch), keys: keyring{a: theirs},
			want: []string{"⚠️ ADDS transfer keys for scratch. They come from production."},
		},
		"the other account has them under one host key": {
			list: []approvalplan.ServerEntry{production}, req: lines(scratch), keys: keyring{a: theirs},
			want: []string{"⚠️ ADDS transfer keys for scratch. They come from production, which now has them under all its host keys."},
		},
		"a third account gets them too": {
			list: []approvalplan.ServerEntry{entry("api", "www", b), production}, req: lines(scratch), keys: keyring{a: theirs},
			want: []string{"⚠️ ADDS transfer keys for scratch, api. They come from production, which now has them under all its host keys."},
		},
		"another account": {
			list: []approvalplan.ServerEntry{entry("scratch", "old", a, b)}, req: lines(scratch), keys: keyring{a: own, b: own},
			want: []string{"⚠️ DROPS the transfer keys of scratch: its account changes. Then run: sshgate xfer-rotate scratch"},
		},
		"another account, a second one used the same keys": {
			list: []approvalplan.ServerEntry{entry("scratch", "old", a, b), production}, req: lines(scratch, production), keys: keyring{a: own, b: own},
			want: []string{"⚠️ DROPS the transfer keys of production, scratch: the account of scratch changes. Then run: sshgate xfer-rotate scratch"},
		},
		"another account that takes no writes": {
			list: []approvalplan.ServerEntry{entry("scratch", "old", a, b)}, req: lines(readOnlyEntry(scratch)), keys: keyring{a: own, b: own},
			want: []string{"⚠️ DROPS the transfer keys of scratch: its account changes."},
		},
		"another account that brings its keys": {
			list: []approvalplan.ServerEntry{entry("scratch", "old", a, b)}, req: bringing(lines(scratch), own), keys: keyring{a: theirs, b: theirs},
			want: []string{"⚠️ REPLACES the transfer keys of scratch."}, checked: []string{"deploy"},
		},
		"more host keys": {
			list: []approvalplan.ServerEntry{entry("scratch", "deploy", a)}, req: lines(entry("scratch", "deploy", a, c)), keys: keyring{a: own},
			want: []string{"⚠️ USES the transfer keys registered earlier for scratch."}, checked: []string{"deploy"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, test.list...), test.req, test.keys, nil, nil)), unusedAssist())
			checkTelegramShape(t, r)
			all := strings.Join(append(slices.Clone(r.parts), r.ready), "\n")
			var got []string
			for _, line := range r.view.Headlines {
				if strings.Contains(line, "transfer keys") && strings.HasPrefix(line, "⚠️ ") {
					got = append(got, line)
				}
			}
			if strings.Join(got, "\n") != strings.Join(test.want, "\n") {
				t.Errorf("the card says\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
			for _, line := range test.want {
				if !slices.Contains(r.view.Closing, line) {
					t.Errorf("the last lines lack %q", line)
				}
				if strings.Contains(line, "production") && strings.Contains(all, "NO CHANGE: production") {
					t.Error("MUTATION-EFFECT card-marks-xfer-changed-no-change\nthe card says that production doesn't change")
				}
				for _, item := range r.view.Items {
					_, named, _ := strings.Cut(item.Heading, ": ")
					if about, _, _ := strings.Cut(line, "."); strings.Contains(about, named) && !slices.Contains(item.Notes, line) {
						t.Errorf("the part of %s lacks %q", named, line)
					}
				}
			}
			for _, account := range []string{"root", "deploy"} {
				if strings.Contains(all, checkAs(account)) != slices.Contains(test.checked, account) {
					t.Errorf("checked as %s: %v", account, !slices.Contains(test.checked, account))
				}
			}
			if len(test.checked) == 0 && strings.Contains(all, "sshgate-xfer-") {
				t.Error("keys on the card without a check")
			}
		})
	}
}

// TestEnrollOtherAccountFirst: if the keys of an account that the signer
// doesn't know are stored for its machine, a card for another account asks to
// check them there, which fails. It says what to do, and that works.
func TestEnrollOtherAccountFirst(t *testing.T) {
	t.Parallel()
	a, b := hostKey("a"), hostKey("b")
	deploy, root := entry("web", "deploy", a, b), entry("web-root", "root", a, b)
	const advice = `⚠️ USES transfer keys registered earlier as "web-root": web. If "web-root" is another account of the same machine, tap Deny and enroll it first. If you no longer use it, tap Deny and run: sshgate xfer-rotate web`
	list, keys := listOf(true), keyring{b: xferPair("web-root")}
	for i, step := range []struct {
		line   approvalplan.ServerEntry
		advice bool
		check  bool // with genkeys, that the card's keys are the account's own
	}{{deploy, true, true}, {root, false, true}, {deploy, false, false}} {
		v, err := BuildView(mustSnapshot(t, enrollPlan(t, list, lines(step.line), keys, nil, nil)), unusedAssist())
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(v.Headlines, "\n")
		if slices.Contains(v.Headlines, advice) != step.advice || slices.Contains(v.Closing, advice) != step.advice || strings.Contains(all, "gate genkeys") != step.check {
			t.Errorf("card %d:\n%s", i+1, all)
		}
		if step.advice {
			continue // denied
		}
		card, after, err := serverlist.Enroll(list, lines(step.line), keys.lookup, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(keys, serverlist.SavedKeys(card))
		list = after
	}
	// A server's own old name is no other account.
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, deploy), lines(entry("front", "deploy", a, b)), keyring{a: xferPair("web")}, nil, nil)), unusedAssist())
	if want := `⚠️ USES transfer keys registered earlier as "web": front.`; !slices.Contains(r.view.Headlines, want) {
		t.Errorf("no line %q:\n%s", want, strings.Join(r.view.Headlines, "\n"))
	}
}
