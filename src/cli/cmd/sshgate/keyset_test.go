package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func TestKeysetArguments(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	command := keysetCommandFn
	t.Cleanup(func() { keysetCommandFn = command })
	type call struct {
		verb  string
		force bool
	}
	var got *call
	keysetCommandFn = func(_ context.Context, c tools.KeysetCeremony, verb string, force bool) int {
		got = &call{verb, force}
		if r := c.Runner; r == nil || r.Servers == nil || r.SSH == nil || r.Phased == nil || r.Approvals == nil || c.SigningKeys == nil || c.Out == nil ||
			c.GatePubPath != filepath.Join(root, "sshgate", "pubkey-distrib", "gate.pub") {
			t.Errorf("incomplete ceremony %+v", c)
		}
		return 1
	}
	for _, tc := range []struct {
		args []string
		exit int
		want *call
	}{
		{[]string{"init"}, 1, &call{"init", false}},
		{[]string{"switch"}, 1, &call{"switch", false}},
		{[]string{"prune"}, 1, &call{"prune", false}},
		{[]string{"prune", "--force-prune"}, 1, &call{"prune", true}},
		{[]string{"--force-prune", "prune"}, 1, &call{"prune", true}},
		{[]string{"--help"}, 0, nil},
		{nil, 2, nil},
		{[]string{"--force-prune"}, 2, nil},
		{[]string{"init", "--force-prune"}, 2, nil},
		{[]string{"switch", "--force-prune"}, 2, nil},
		{[]string{"init", "prune"}, 2, nil},
		{[]string{"rotate"}, 2, nil},
		{[]string{"prune", "--yes"}, 2, nil},
	} {
		got = nil
		exit := run(append([]string{"keyset"}, tc.args...))
		if exit != tc.exit || (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("keyset %q: exit %d, ran %+v; want %d, %+v", tc.args, exit, got, tc.exit, tc.want)
		}
	}
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Errorf("wrote %v, %v", left, err)
	}
}

// "sshgate add" gets the same question to the signer as "sshgate keyset".
func TestProvisionAsksTheSigner(t *testing.T) {
	ask := signingKeys
	t.Cleanup(func() { signingKeys = ask })
	want := errors.New("asked")
	signingKeys = func(context.Context) (tools.SigningKeys, error) { return tools.SigningKeys{}, want }
	if _, err := provisionConfig(t.TempDir()).SigningKeys(context.Background()); !errors.Is(err, want) {
		t.Fatal(err)
	}
}
