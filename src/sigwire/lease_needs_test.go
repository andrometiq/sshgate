package sigwire_test

import (
	"testing"

	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// An outside test package, because keyset imports sigwire: NeedsLease spells
// these words out, and this holds them together.
func TestNeedsLease(t *testing.T) {
	t.Parallel()
	if want := "grep -h . " + hostkey.DefaultHostKeyGlob; sigwire.HostKeysCommand != want {
		t.Errorf("HostKeysCommand is %q; the gate reads the keys of %q", sigwire.HostKeysCommand, want)
	}
	for line, want := range map[string]bool{
		"":                            false,
		"SSHGATE_VERSION":             false,
		"SSHGATE_JAIL":                false,
		keyset.StatusVerb:             false,
		sigwire.HostKeysCommand:       false,
		"SSHGATE_SIG:abc:def df":      false,
		keyset.UpdateVerbPrefix + "x": false,

		"df -h":                            true,
		" ":                                true,
		sigwire.EnvelopeConfinedNet + "df": true,
		sigwire.EnvelopeConfinedNet + sigwire.HostKeysCommand: true,
		sigwire.HostKeysCommand + " ":                         true,
		sigwire.HostKeysCommand + " /etc/passwd":              true,
		"grep -h . /etc/ssh/*":                                true,
		"SSHGATE_VERSION x":                                   true,
		"SSHGATE_JAIL df":                                     true,
		keyset.StatusVerb + " x":                              true,
		keyset.UpdateVerb:                                     true,
		" SSHGATE_SIG:abc:def df":                             true,
		"SSHGATE_LEASE:a.b.c " + sigwire.HostKeysCommand:      true,
	} {
		if got := sigwire.NeedsLease(line); got != want {
			t.Errorf("NeedsLease(%q) = %v; want %v", line, got, want)
		}
	}
}
