package tools

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A gate finds its host keys only in /etc/ssh/ssh_host_*.pub. If sshd uses one
// from elsewhere, the gate would refuse every write that sshgate add promises.
func TestProvisionRefusesHostKeyThatGateCannotFind(t *testing.T) {
	noFiles := func() (string, error) { return "", &RemoteExitError{Code: 2, Stderr: "No such file or directory"} }
	otherKeys := func() (string, error) { return madeKeyLines("other", "third"), nil }
	for name, tc := range map[string]struct {
		hostKeys func() (string, error)
		readOnly bool
		want     []string // of the refusal; nil: it is added
	}{
		"other keys":             {otherKeys, false, []string{"would refuse every write", "nothing was changed on the server", madeFingerprint("web"), "ssh_host_extra_key.pub", "run sshgate add again", "--read-only"}},
		"no files":               {noFiles, false, []string{"would refuse every write", madeFingerprint("web")}},
		"connection lost":        {func() (string, error) { return "", errors.New("connection reset") }, false, []string{"read the server's host keys", "connection reset"}},
		"one file is unreadable": {func() (string, error) { return madeKeyLines("other", "web"), &RemoteExitError{Code: 2} }, false, nil},
		"read-only, other keys":  {otherKeys, true, nil},
		"read-only, no files":    {noFiles, true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
			host := newLocalShellHost(t, pub, "web")
			host.hostKeys = tc.hostKeys
			pasted := plainPastedLine(t, pub)
			host.writeAuthKeys(pasted)
			host.install()
			_, err := Provision(context.Background(), cfg, ProvisionInput{Alias: "web", Host: "web.example", User: "u", ReadOnly: tc.readOnly})
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Provision: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("MUTATION-EFFECT host-key-not-checked: the server was added")
			}
			wantTexts(t, err.Error(), tc.want)
			now, readErr := host.readAuthKeys()
			if readErr != nil || !slices.Equal(now, pasted) || host.gateDirExists() || host.lockExists() {
				t.Errorf("the server was left changed: keys %q (%v), gate %t, lock %t", now, readErr, host.gateDirExists(), host.lockExists())
			}
			if strings.Contains(err.Error(), "also failed") {
				t.Error(err)
			}
		})
	}
}
