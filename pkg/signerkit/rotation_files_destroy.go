package signerkit

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const reportTimeFormat = "2006-01-02 15:04:05 MST"

// DestroyOldKey is --rotate-key=destroy-old. A server that accepts only the old
// key takes no more changes once that key is gone, and nothing brings the key
// back. So if its private half is still here, this first asks read for the
// signer's server list and what clients reported, and writes to out what
// CheckDestroyOld finds. Any doubt ends it there, with no file touched, unless
// force is set.
//
// The check and the destruction run under one lock on the key directory, so no
// other --rotate-key can switch keys in between.
func DestroyOldKey(keyPath, pubPath string, force bool, out io.Writer, read func() (serverlist.List, []serverlist.Report, error)) (KeyFilesResult, error) {
	return rotateKeyFiles(keyPath, pubPath, RotateKeyDestroyOld, func() error {
		var list serverlist.List
		var reports []serverlist.Report
		var unasked []string
		active, since, there, err := oldKeySince(keyPath)
		if err == nil && !there {
			return nil // RotateKeyFiles says that there is nothing to destroy
		}
		if err == nil {
			if list, reports, err = read(); err != nil {
				err = nothingChecked(err)
			} else {
				unasked, err = CheckDestroyOld(list, reports, active, since, time.Now())
			}
		}
		switch {
		case err == nil:
			fmt.Fprintf(out, "Checked: every server on the signer's list that takes writes was reported since the switch (%s) as accepting the new key.\nA server that is not on the list was not checked.\n",
				since.UTC().Format(reportTimeFormat))
			// A report is a client's word, so the person sees whose.
			for _, e := range list.Entries {
				if last := lastReport(e, reports); !last.At.IsZero() {
					fmt.Fprintf(out, "  %s: %s\n", e.Name, reportedBy(last))
				}
			}
			if len(unasked) > 0 {
				fmt.Fprintf(out, "Not checked, as the list has them as read-only and nobody reported keys for them: %s\n", strings.Join(unasked, ", "))
			}
			return nil
		case force:
			fmt.Fprintf(out, "%v\nGoing on because of --force.\n", err)
			return nil
		}
		// The list can be longer than a line of the log may be.
		fmt.Fprintf(out, `%v
Once the old key is gone, a server that accepts only that key takes no more writes, until you re-key it by hand.
On each machine and login that uses this signer, run "sshgate servers enroll" if its servers are not on the signer's list yet, then "sshgate keyset prune": at its end it reports the keys of its servers. Then run this command again.
To destroy the old key without this check, add --force.
`, err)
		return errors.New("the check stopped it, so nothing was destroyed")
	})
}

func nothingChecked(cause error) error { return fmt.Errorf("Nothing was checked: %w.", cause) }

// oldKeySince reports whether a private key other than K is still in the slot
// old, and since when K signs in its place: K.old.pub is written right before
// the switch, and nothing writes it again while K.old is there.
func oldKeySince(keyPath string) (active ed25519.PublicKey, since time.Time, there bool, err error) {
	fail := func(cause error) (ed25519.PublicKey, time.Time, bool, error) {
		return nil, time.Time{}, true, nothingChecked(cause)
	}
	key, err := LoadKey(keyPath)
	if err != nil {
		return fail(err)
	}
	active = publicHalf(key)
	old := siblingPath(keyPath, slotOld)
	if _, err := os.Lstat(old); errors.Is(err, fs.ErrNotExist) {
		return active, time.Time{}, false, nil
	} else if err != nil {
		return fail(err)
	}
	// A damaged K.old can't be compared. The reports still tell whether anything
	// needs it.
	oldKey, oldErr := LoadKey(old)
	if oldErr == nil && publicHalf(oldKey).Equal(active) {
		return active, time.Time{}, false, nil
	}
	public, err := readPublicFile(old + ".pub")
	if err != nil {
		return fail(fmt.Errorf("the time of the switch is not known: %w", err))
	}
	if public.Equal(active) || oldErr == nil && !public.Equal(publicHalf(oldKey)) {
		return fail(fmt.Errorf("the time of the switch is not known: %s.pub is not the public half of %s", old, old))
	}
	info, err := os.Lstat(old + ".pub")
	if err != nil {
		return fail(err)
	}
	return active, info.ModTime(), true, nil
}

// CheckDestroyOld reports which servers may still need the key that signed
// before active: the listed ones that take writes, unless a client reported
// since the switch that the gate accepts active. nil means that there is none.
// The error is what a person reads, one line per server. unasked names the
// read-only entries that it passed over.
//
// The list can still have a server as read-only that was set up again to take
// writes. Only a gate that holds signing keys is ever reported, so with a report
// such an entry is checked like the others.
//
// A report is unsigned and came through a client, so nil is a hint too, no proof.
func CheckDestroyOld(l serverlist.List, reports []serverlist.Report, active ed25519.PublicKey, since, now time.Time) (unasked []string, err error) {
	if len(l.Entries) == 0 {
		return nil, nothingChecked(errors.New("the signer's server list is empty"))
	}
	var open []string
	checked := 0
	for _, e := range l.Entries {
		if e.ReadOnly && !slices.ContainsFunc(reports, func(r serverlist.Report) bool { return isAbout(r, e) }) {
			unasked = append(unasked, e.Name)
			continue
		}
		checked++
		if why := unconfirmed(e, reports, sigwire.KeyID(active), since, now); why != "" {
			if e.ReadOnly {
				why += "; the list has it as read-only, but it holds signing keys"
			}
			open = append(open, fmt.Sprintf("  %s (%s@%s): %s", e.Name, e.Account, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), why))
		}
	}
	switch {
	case checked == 0:
		return nil, nothingChecked(errors.New("no server on the signer's list takes writes"))
	case len(open) > 0:
		return unasked, fmt.Errorf("These servers may still need the old key. Nobody has reported since the switch (%s) that they accept the new one:\n%s",
			since.UTC().Format(reportTimeFormat), strings.Join(open, "\n"))
	}
	return unasked, nil
}

// lastReport is the newest report on e, or the zero one.
func lastReport(e ap.ServerEntry, reports []serverlist.Report) (last serverlist.Report) {
	for _, r := range reports {
		if isAbout(r, e) && !r.At.Before(last.At) {
			last = r
		}
	}
	return last
}

func reportedBy(r serverlist.Report) string {
	by := r.By
	if !ap.ValidOperatorID(by) {
		by = strconv.Quote(by)
	}
	return fmt.Sprintf("last reported by %s at %s", by, r.At.UTC().Format(reportTimeFormat))
}

func isAbout(r serverlist.Report, e ap.ServerEntry) bool {
	return r.Account == e.Account && slices.Contains(e.Fingerprints, r.Fingerprint)
}

// unconfirmed says why the last report on e doesn't show that its gate accepts
// the key keyID since the switch, or "". Two logins can report one server under
// different host keys, so the last one of all counts; the hosted signer keeps
// whole seconds, so there may be several.
//
// A report from the second of the switch doesn't count: the clock of a file runs
// a little behind the clock of the report.
func unconfirmed(e ap.ServerEntry, reports []serverlist.Report, keyID string, since, now time.Time) string {
	var last serverlist.Report
	accepts := false
	for _, r := range reports {
		if !isAbout(r, e) || r.At.Before(last.At) {
			continue
		}
		has := slices.Contains(r.KeyIDs, keyID)
		accepts = has && (accepts || !r.At.Equal(last.At))
		last = r
	}
	if last.At.IsZero() {
		return "never reported"
	}
	said := reportedBy(last)
	switch {
	case len(last.KeyIDs) == 0: // every client sends one or more
		return said + ", which was revoked since"
	case !accepts:
		return said + ", without the new key"
	case last.At.Unix() <= since.Unix():
		return said + ", not since the switch"
	case last.At.After(now):
		return said + ", which is later than the clock here"
	}
	return ""
}
