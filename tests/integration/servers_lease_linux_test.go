//go:build integration

package integration_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const leasePub = ".sshgate-gate/lease.pub"

// `sshgate servers lease` with the real gate and both signers: the card shows the
// line, a read then needs a lease, and off ends that.
func TestServersLease(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, archive := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("web", "deploy", web)
		l.run(1, "servers lease on web", "Nothing was changed on web: it is not on the signer's list. Enroll it first: sshgate servers enroll web")
		enroll := l.start("servers", "enroll", "web")
		nextCard(t, s).approve()
		enroll.wait(0)

		on := l.start("servers", "lease", "on", "web")
		card := nextCard(t, s)
		_, line, _ := strings.Cut(on.printed.String(), "Asking for approval to run this on web:\n\n  ")
		line, _, _ = strings.Cut(line, "\n")
		requireTexts(t, card.text, line)
		card.approve()
		on.wait(0, "From now on web answers reads only from machines that run SSHGate v0.4 and use a signer that it accepts: this one.", "Reads on web need a lease now, and one just worked.")
		if key := web.file("deploy", leasePub); len(key) != 65 || !strings.Contains(line, "echo "+key[:64]+" > ") {
			t.Errorf("lease.pub is %q after %q", key, line)
		}
		l.run(0, "servers check web", "read lease: on\n")
		l.run(0, "servers lease on web", "Reads on web need a lease now, and one just worked.")
		requireNoCard(t, s)

		off := l.start("servers", "lease", "off", "web")
		card = nextCard(t, s)
		requireTexts(t, card.text, "rm -f ~/.sshgate-gate/lease.pub")
		card.approve()
		off.wait(0, "Reads on web need no lease.")

		// A read-only server gets the line from the person's own login.
		l.has("archive", "deploy", archive)
		l.forget("archive")
		if err := os.Remove(filepath.Join(archive.accounts["deploy"], ".sshgate-gate/gate.pub")); err != nil {
			t.Fatal(err)
		}
		l.register("archive", "deploy", archive)
		enroll = l.start("servers", "enroll", "archive")
		nextCard(t, s).approve()
		enroll.wait(0)
		out := l.run(1, "servers lease on archive", "Read lease of archive: off: the line did not change it")
		_, line, _ = strings.Cut(out, "\n  sh -c '")
		line, _, _ = strings.Cut(line, "\n")
		archive.console("deploy", "sh -c '"+line)
		l.run(0, "servers lease on archive", "Reads on archive need a lease now, and one just worked.")
		requireNoCard(t, s)
	})
}
