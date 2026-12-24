package signerkit

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

var switchedAt = time.Date(2026, 1, 2, 3, 4, 5, 600_000_000, time.UTC)

// switched is a key directory after a switch at switchedAt.
func switched(t *testing.T) (d keyDirectory, activeID string) {
	t.Helper()
	d = newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext)
	if err := os.Chtimes(d.key()+".old.pub", switchedAt, switchedAt); err != nil {
		t.Fatal(err)
	}
	return d, sigwire.KeyID(d.read().Active)
}

func (d keyDirectory) destroyOld(force bool, list serverlist.List, reports []serverlist.Report, readErr error) (string, error) {
	var out bytes.Buffer
	_, err := DestroyOldKey(d.key(), d.pub(), force, &out, func() (serverlist.List, []serverlist.Report, error) { return list, reports, readErr })
	return out.String(), err
}

// stops expects that nothing in the key directory changes.
func (d keyDirectory) stops(list serverlist.List, reports []serverlist.Report, readErr error, want ...string) {
	d.t.Helper()
	before := d.files()
	decided := false
	setRotationHook(d.t, func(operation, path string) {
		if !decided {
			d.t.Errorf("%s %s before the decision", operation, path)
		}
	})
	out, err := d.destroyOld(false, list, reports, readErr)
	decided = true
	if err == nil || !strings.Contains(err.Error(), "nothing was destroyed") {
		d.t.Fatalf("MUTATION-EFFECT destroy-old-not-stopped\n%v:\n%s", err, out)
	}
	if after := d.files(); !maps.Equal(before, after) {
		d.t.Fatalf("it stopped but changed the files: %v", slices.Sorted(maps.Keys(after)))
	}
	for _, text := range append(want, `"sshgate keyset prune"`, "add --force") {
		if !strings.Contains(out, text) {
			d.t.Errorf("no %q in:\n%s", text, out)
		}
	}
}

func reportAt(e ap.ServerEntry, key int, at time.Time, ids ...string) serverlist.Report {
	return serverlist.Report{Account: e.Account, Fingerprint: e.Fingerprints[key], KeyIDs: ids, By: "laptop", At: at}
}

func TestDestroyOldListsUnreported(t *testing.T) {
	d, id := switched(t)
	later := switchedAt.Add(time.Hour)
	reader := newServer("reader")
	reader.ReadOnly = true
	twoKeys := newServer("two-keys")
	twoKeys.Fingerprints = append(twoKeys.Fingerprints, legacyFingerprint("second"))
	slices.Sort(twoKeys.Fingerprints)
	list := serverlist.List{Entries: []ap.ServerEntry{newServer("done"), newServer("never"), newServer("early"), newServer("old-key"), newServer("future"), reader, twoKeys}}
	reports := []serverlist.Report{
		reportAt(newServer("done"), 0, later, id, oneKeyID),
		reportAt(newServer("early"), 0, switchedAt.Add(-time.Minute), id),
		reportAt(newServer("old-key"), 0, later, oneKeyID),
		reportAt(newServer("future"), 0, time.Now().Add(time.Hour), id),
		reportAt(moved(newServer("never"), "root"), 0, later, id), // another account
		reportAt(twoKeys, 0, later, id),
		reportAt(twoKeys, 1, later.Add(time.Minute), oneKeyID), // the last word on it
	}
	d.stops(list, reports, nil,
		"since the switch (2026-01-02 03:04:05 UTC)",
		"  never (deploy@never.example.net:22): never reported\n",
		"  early (deploy@early.example.net:22): last reported by laptop at 2026-01-02 03:03:05 UTC, not since the switch\n",
		"  old-key (deploy@old-key.example.net:22): last reported by laptop at 2026-01-02 04:04:05 UTC, without the new key\n",
		", which is later than the clock here\n",
		"  two-keys (deploy@two-keys.example.net:22): last reported by laptop at 2026-01-02 04:05:05 UTC, without the new key\n")
	if out, _ := d.destroyOld(false, list, reports, nil); strings.Contains(out, "  done") || strings.Contains(out, "reader") {
		t.Errorf("it names a server that is done, or that takes no writes:\n%s", out)
	}

	// With a report on each, the key goes.
	reports = nil
	for _, e := range list.Entries {
		if !e.ReadOnly {
			reports = append(reports, reportAt(e, 0, later, id))
		}
	}
	out, err := d.destroyOld(false, list, reports, nil)
	if err != nil || !strings.Contains(out, "Checked: every server") || !strings.Contains(out, "not on the list was not checked") ||
		!strings.Contains(out, "read-only and nobody reported keys for them: reader\n") {
		t.Fatalf("%v:\n%s", err, out)
	}
	if files := d.read(); files.OtherPrivate || files.OtherSlot != "old" {
		t.Fatalf("destroy-old left %+v", files)
	}
	// Nothing is left to destroy, so nobody asks the list again.
	if out, err := d.destroyOld(false, serverlist.List{}, nil, errors.New("asked")); err != nil || out != "" {
		t.Fatalf("%v:\n%s", err, out)
	}
}

// The list can have a server as read-only that was set up again to take writes.
// A report on it shows that its gate holds signing keys.
func TestDestroyOldChecksReportedReadOnly(t *testing.T) {
	d, id := switched(t)
	later := switchedAt.Add(time.Hour)
	reader := newServer("reader")
	reader.ReadOnly = true
	list := serverlist.List{Entries: []ap.ServerEntry{webServer, reader}}
	web := reportAt(webServer, 0, later, id)
	d.stops(list, []serverlist.Report{web, reportAt(reader, 0, later, oneKeyID)}, nil,
		"  reader (deploy@reader.example.net:22): last reported by laptop at 2026-01-02 04:04:05 UTC, without the new key; the list has it as read-only, but it holds signing keys\n")
	// Its reporter was revoked: the report confirms nothing, but still shows the keys.
	d.stops(list, []serverlist.Report{web, reportAt(reader, 0, later)}, nil,
		"  reader (deploy@reader.example.net:22): last reported by laptop at 2026-01-02 04:04:05 UTC, which was revoked since; the list has it as read-only, but it holds signing keys\n")
	out, err := d.destroyOld(false, list, []serverlist.Report{web, reportAt(reader, 0, later, id)}, nil)
	if err != nil || strings.Contains(out, "Not checked") || !strings.Contains(out, "\n  web-1: last reported by laptop at 2026-01-02 04:04:05 UTC\n  reader: last reported by laptop at 2026-01-02 04:04:05 UTC\n") {
		t.Fatalf("%v:\n%s", err, out)
	}
}

// The edge of the switch: a report counts from the second after it.
func TestDestroyOldTimeEdge(t *testing.T) {
	t.Parallel()
	active := ed25519.PublicKey(bytes.Repeat([]byte{7}, 32))
	id := sigwire.KeyID(active)
	list := serverlist.List{Entries: []ap.ServerEntry{webServer}}
	second := switchedAt.Truncate(time.Second)
	now := second.Add(time.Hour)
	markedBefore, markedWithoutKey := false, false
	for _, c := range []struct {
		at   time.Time
		want string
	}{
		{second.Add(-time.Second), "not since the switch"},
		{second, "not since the switch"},
		{switchedAt, "not since the switch"},
		{switchedAt.Add(time.Millisecond), "not since the switch"},
		{second.Add(time.Second), ""},
		{now, ""},
		{now.Add(time.Nanosecond), "later than the clock here"},
	} {
		_, err := CheckDestroyOld(list, []serverlist.Report{reportAt(webServer, 0, c.at, id)}, active, switchedAt, now)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			if c.want == "not since the switch" && err == nil && !markedBefore {
				markedBefore = true
				t.Log("MUTATION-EFFECT destroy-old-accepts-before-switch")
			}
			t.Errorf("reported at %v: %v, want %q", c.at, err, c.want)
		}
	}
	// Two reports from one second: both must hold the key, in either order.
	two := webServer
	two.Fingerprints = append(slices.Clone(two.Fingerprints), legacyFingerprint("second"))
	list.Entries[0] = two
	with, without := reportAt(two, 0, now, id), reportAt(two, 1, now, oneKeyID)
	for _, reports := range [][]serverlist.Report{{with, without}, {without, with}} {
		if _, err := CheckDestroyOld(list, reports, active, switchedAt, now); err == nil {
			if !markedWithoutKey {
				markedWithoutKey = true
				t.Log("MUTATION-EFFECT destroy-old-accepts-without-new-key")
			}
			t.Errorf("%+v pass", reports)
		}
	}
	without.KeyIDs = append(without.KeyIDs, id)
	if _, err := CheckDestroyOld(list, []serverlist.Report{with, without}, active, switchedAt, now); err != nil {
		t.Error(err)
	}
	without.By, without.KeyIDs = "a\nb", nil
	if _, err := CheckDestroyOld(list, []serverlist.Report{without}, active, switchedAt, now); err == nil || !strings.Contains(err.Error(), `by "a\nb" at`) {
		if err == nil && !markedWithoutKey {
			markedWithoutKey = true
			t.Log("MUTATION-EFFECT destroy-old-accepts-without-new-key")
		}
		t.Errorf("a name with a line break: %v", err)
	}
}

func TestDestroyOldNothingChecked(t *testing.T) {
	reader := webServer
	reader.ReadOnly = true
	web := serverlist.List{Entries: []ap.ServerEntry{webServer}}
	for name, c := range map[string]struct {
		spoil func(d keyDirectory) error
		list  serverlist.List
		err   error
		want  string
	}{
		"no list":        {list: serverlist.List{}, want: "the signer's server list is empty"},
		"only read-only": {list: serverlist.List{Entries: []ap.ServerEntry{reader}}, want: "no server on the signer's list takes writes"},
		"unreadable":     {err: errors.New("the list is damaged"), want: "the list is damaged"},
		"no public half": {list: web, spoil: func(d keyDirectory) error { return os.Remove(d.key() + ".old.pub") }, want: "the time of the switch is not known"},
		"bad public half": {list: web, spoil: func(d keyDirectory) error {
			return os.WriteFile(d.key()+".old.pub", []byte("short"), 0o644)
		}, want: "the time of the switch is not known"},
		"public half of another key": {list: web, spoil: func(d keyDirectory) error {
			return os.WriteFile(d.key()+".old.pub", bytes.Repeat([]byte{7}, 32), 0o644)
		}, want: "is not the public half of"},
		"public half of the active key, old key damaged": {list: web, spoil: func(d keyDirectory) error {
			return errors.Join(os.WriteFile(d.key()+".old.pub", d.read().Active, 0o644), os.WriteFile(d.key()+".old", []byte("x"), 0o600))
		}, want: "is not the public half of"},
	} {
		t.Run(name, func(t *testing.T) {
			d, id := switched(t)
			if c.spoil != nil {
				if err := c.spoil(d); err != nil {
					t.Fatal(err)
				}
			}
			var reports []serverlist.Report
			if name != "only read-only" {
				reports = append(reports, reportAt(webServer, 0, switchedAt.Add(time.Hour), id))
			}
			d.stops(c.list, reports, c.err, "Nothing was checked: ", c.want)
		})
	}
}

func TestDestroyOldForce(t *testing.T) {
	d, _ := switched(t)
	list := serverlist.List{Entries: []ap.ServerEntry{webServer, dbServer}}
	stopped, err := d.destroyOld(false, list, nil, nil)
	if err == nil {
		t.Fatalf("MUTATION-EFFECT destroy-old-skips-unreported\ndestroyed old key with no reports:\n%s", stopped)
	}
	forced, err := d.destroyOld(true, list, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lines, _, _ := strings.Cut(stopped, "Once the old key is gone")
	if !strings.Contains(lines, "web-1") || forced != lines+"Going on because of --force.\n" {
		t.Errorf("stopped:\n%s\nforced:\n%s", stopped, forced)
	}
	if files := d.read(); files.OtherPrivate || files.OtherSlot != "old" {
		t.Errorf("destroy-old --force left %+v", files)
	}

	d, _ = switched(t)
	if out, err := d.destroyOld(true, serverlist.List{}, nil, errors.New("damaged")); err != nil || !strings.Contains(out, "Nothing was checked: damaged.\nGoing on because of --force.\n") || d.read().OtherPrivate {
		t.Errorf("%v:\n%s", err, out)
	}
}

// The check runs under the lock of the key directory: a switch back that starts
// meanwhile waits, and finds no old key.
func TestDestroyOldHoldsTheLock(t *testing.T) {
	d, id := switched(t)
	active := d.read().Active
	other := make(chan error, 1)
	var out bytes.Buffer
	_, err := DestroyOldKey(d.key(), d.pub(), false, &out, func() (serverlist.List, []serverlist.Report, error) {
		go func() {
			_, err := d.run(RotateKeyUseOld)
			other <- err
		}()
		select {
		case err := <-other:
			return serverlist.List{}, nil, fmt.Errorf("use-old ran beside the check: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		return serverlist.List{Entries: []ap.ServerEntry{webServer}}, []serverlist.Report{reportAt(webServer, 0, switchedAt.Add(time.Hour), id)}, nil
	})
	if err != nil {
		t.Fatalf("%v:\n%s", err, out.String())
	}
	if err := <-other; err == nil || !d.read().Active.Equal(active) {
		t.Fatalf("use-old after destroy-old: %v", err)
	}
}
