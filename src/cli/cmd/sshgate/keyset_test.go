package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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
		if r := c.Runner; r == nil || r.Servers == nil || r.Phased == nil || r.Approvals == nil || c.SigningKeys == nil || c.Lookup == nil || c.Report == nil || c.Out == nil ||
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

// The question goes to the socket of the environment, and the answer comes back.
func TestSigningKeysAsksTheSocket(t *testing.T) {
	const answer = `{"approval_proto":1,"ok":true,"signing_keys":{"active":"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="}}` + "\n"
	socket := filepath.Join(t.TempDir(), "s")
	t.Setenv("SSHGATE_SIGNER_SOCK", socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	asked := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		asked <- line
		_, _ = io.WriteString(conn, answer)
	}()
	keys, err := signingKeys(t.Context())
	if err != nil || keys.Active != "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=" {
		t.Fatalf("MUTATION-EFFECT signing-keys-asked-elsewhere\nsigningKeys = %+v, %v", keys, err)
	}
	if line := <-asked; !strings.Contains(line, `"signing_keys_v2"`) {
		t.Errorf("asked %q", line)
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
