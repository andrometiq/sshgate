package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func TestParseUserHostPort(t *testing.T) {
	cases := []struct {
		in       string
		wantUser string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"deploy@host.example.com", "deploy", "host.example.com", 22, false},
		{"deploy@host.example.com:2222", "deploy", "host.example.com", 2222, false},
		{"u@10.0.0.5", "u", "10.0.0.5", 22, false},
		{"u@10.0.0.5:22", "u", "10.0.0.5", 22, false},
		// An account can be user@domain; a host never holds an @.
		{"user@example.com@host.example.org", "user@example.com", "host.example.org", 22, false},
		{"user@example.com@10.0.0.5:2222", "user@example.com", "10.0.0.5", 2222, false},
		// Errors.
		{"host.example.com", "", "", 0, true}, // no user@
		{"@host", "", "", 0, true},            // empty user
		{"u@", "", "", 0, true},               // empty host
		{"u@host:0", "", "", 0, true},         // port out of range
		{"u@host:99999", "", "", 0, true},     // port out of range
		{"u@host:abc", "", "", 0, true},       // non-numeric port
		{"", "", "", 0, true},                 // empty
	}
	for _, c := range cases {
		user, host, port, err := parseUserHostPort(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseUserHostPort(%q) = (%q,%q,%d,nil); want error", c.in, user, host, port)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseUserHostPort(%q) error = %v; want nil", c.in, err)
			continue
		}
		if user != c.wantUser || host != c.wantHost || port != c.wantPort {
			t.Errorf("parseUserHostPort(%q) = (%q,%q,%d); want (%q,%q,%d)",
				c.in, user, host, port, c.wantUser, c.wantHost, c.wantPort)
		}
	}
}

// accountSSH is a server whose gate calls the login by another name.
type accountSSH struct{ account string }

func (s accountSSH) Run(context.Context, string, string, int, string) ([]byte, []byte, int, error) {
	return []byte(`{"v":1,"sig_v2":true,"account":"` + s.account + `"}`), nil, 0, nil
}

// The command that the account_mismatch text prints, fed back to "sshgate add",
// registers the account the server named.
func TestAccountRemedyParses(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	provision := provisionAddFn
	t.Cleanup(func() { provisionAddFn = provision })
	printed := regexp.MustCompile(`run "sshgate add (\S+) (\S+)"`)
	for _, account := range []string{"user@example.com", "First.Last", "0abc", strings.Repeat("a", 64)} {
		for _, host := range []string{"host.example.org", "10.0.0.5", "2001:db8::5"} {
			servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := servers.Add("web", registry.Entry{Host: host, Port: 2222, User: "deploy", Fingerprint: "SHA256:x", AddedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			runner := &tools.Runner{Servers: servers, Sign: &sign.Client{}, SSH: accountSSH{account}}
			_, err = runner.Run(context.Background(), tools.RunInput{Alias: "web", Command: "touch /tmp/x", Reason: "test"})
			if err == nil {
				t.Fatal("the write was not refused")
			}
			command := printed.FindStringSubmatch(err.Error())
			if command == nil {
				t.Fatalf("no command in %q", err)
			}
			targets := map[string]int{command[2]: 2222}
			if !strings.Contains(host, ":") { // a bare IPv6 address needs its port
				targets[strings.TrimSuffix(command[2], ":2222")] = 22
			}
			for target, port := range targets {
				var got tools.ProvisionInput
				var provisionErr error
				provisionAddFn = func(ctx context.Context, cfg tools.ProvisionConfig, in tools.ProvisionInput) (tools.ProvisionOutput, error) {
					got = in
					out, err := provision(ctx, cfg, in)
					provisionErr = err
					return out, err
				}
				run([]string{"add", command[1], target})
				if got.Alias != "web" || got.User != account || got.Host != host || got.Port != port {
					t.Errorf("MUTATION-EFFECT add-target-misread %s\n%+v; want %s on %s port %d", target, got, account, host, port)
				}
				// Past validation, provisioning stops at the missing SSH key.
				if provisionErr == nil || !strings.Contains(provisionErr.Error(), "sshgate pubkey") {
					t.Errorf("add %s: %v; want it past validation", target, provisionErr)
				}
			}
		}
	}
}

// TestRunDispatch covers the top-level subcommand routing for the no-arg and
// unknown-subcommand error paths (exit code 2) and help (exit code 0).
func TestRunDispatch(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Errorf("run(nil) = %d; want 2 (usage error)", code)
	}
	if code := run([]string{"bogus"}); code != 2 {
		t.Errorf("run(bogus) = %d; want 2 (unknown subcommand)", code)
	}
	if code := run([]string{"help"}); code != 0 {
		t.Errorf("run(help) = %d; want 0", code)
	}
	// `add` with the wrong number of positionals is a usage error.
	if code := run([]string{"add", "onlyalias"}); code != 2 {
		t.Errorf("run(add onlyalias) = %d; want 2 (usage error)", code)
	}
	if code := run([]string{"add", "alias", "u@host", "--bogus"}); code != 2 {
		t.Errorf("run(add ... --bogus) = %d; want 2 (unknown flag)", code)
	}
}

func TestRunAddJailFlags(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	orig := provisionAddFn
	t.Cleanup(func() { provisionAddFn = orig })

	var got tools.ProvisionInput
	provisionAddFn = func(_ context.Context, _ tools.ProvisionConfig, in tools.ProvisionInput) (tools.ProvisionOutput, error) {
		got = in
		return tools.ProvisionOutput{
			Alias:          in.Alias,
			Host:           in.Host,
			Port:           in.Port,
			User:           in.User,
			Fingerprint:    "SHA256:test",
			BinaryPath:     "~/.sshgate-gate/gate",
			VerifiedOK:     true,
			ReadOnlyMode:   in.ReadOnly,
			HostCapability: capability.UnknownView(),
		}, nil
	}

	// Omitted --net MUST pass "" (distinct from explicit --net=deny so recovery
	// never silently asserts deny).
	if code := run([]string{"add", "srv", "u@10.0.0.1"}); code != 0 {
		t.Fatalf("default add exit=%d; want 0", code)
	}
	if got.Net != "" || got.AcceptClassifierOnly || got.ReadOnly {
		t.Fatalf("omitted flags got=%+v; want Net=\"\" AcceptClassifierOnly=false ReadOnly=false", got)
	}

	// Explicit --net=deny + --read-only
	if code := run([]string{"add", "srv", "u@10.0.0.1", "--ro", "--net=deny"}); code != 0 {
		t.Fatalf("--net=deny exit=%d; want 0", code)
	}
	if got.Net != "deny" || !got.ReadOnly || got.AcceptClassifierOnly {
		t.Fatalf("--net=deny got=%+v", got)
	}

	// Explicit --net allow (space form) + --accept-classifier-only
	if code := run([]string{"add", "srv", "u@10.0.0.1", "--net", "allow", "--accept-classifier-only"}); code != 0 {
		t.Fatalf("--net allow exit=%d; want 0", code)
	}
	if got.Net != "allow" || !got.AcceptClassifierOnly || got.ReadOnly {
		t.Fatalf("--net allow got=%+v", got)
	}

	// Invalid / duplicate / unsupported flags must exit 2 without invoking Provision.
	for _, bad := range [][]string{
		{"add", "srv", "u@10.0.0.1", "--net=open"},
		{"add", "srv", "u@10.0.0.1", "--net"},
		{"add", "srv", "u@10.0.0.1", "--net=deny", "--net=allow"},
		{"add", "srv", "u@10.0.0.1", "--accept-fs=network"},
	} {
		got = tools.ProvisionInput{}
		if code := run(bad); code != 2 {
			t.Errorf("run(%v) exit=%d; want 2", bad, code)
		}
		if got.Alias != "" {
			t.Errorf("run(%v) invoked Provision despite invalid flag", bad)
		}
	}
}

func TestRunAddProvisionBusyExit75(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	orig := provisionAddFn
	t.Cleanup(func() { provisionAddFn = orig })
	provisionAddFn = func(_ context.Context, _ tools.ProvisionConfig, _ tools.ProvisionInput) (tools.ProvisionOutput, error) {
		return tools.ProvisionOutput{}, fmt.Errorf("%w: lock exists", tools.ErrProvisionBusy)
	}
	if code := run([]string{"add", "srv", "u@10.0.0.1"}); code != 75 {
		t.Fatalf("run(add) with ErrProvisionBusy = %d; want 75", code)
	}
}

func TestRunXferRotateProvisionBusyExit75(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	installFakePlan(t, func(alias, _ string) (tools.XferRoute, error) { return tools.XferRoute{Label: alias}, nil })
	orig := rotateXferKeysFn
	t.Cleanup(func() { rotateXferKeysFn = orig })
	rotateXferKeysFn = func(_ context.Context, _ tools.ProvisionConfig, _ tools.RotateInput) (tools.RotateOutput, error) {
		return tools.RotateOutput{}, fmt.Errorf("%w: lock exists", tools.ErrProvisionBusy)
	}
	if code := run([]string{"xfer-rotate", "srv"}); code != 75 {
		t.Fatalf("run(xfer-rotate) with ErrProvisionBusy = %d; want 75", code)
	}
}

// TestDocsCLISubcommandsExist prevents docs, slash commands, and skills from
// prescribing nonexistent `sshgate <subcommand>` invocations (e.g. `sshgate status`
// when only MCP `sshgate.status` / `/sshgate:status` exists).
func TestDocsCLISubcommandsExist(t *testing.T) {
	t.Parallel()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// src/cli/cmd/sshgate -> repo root is ../../../..
	root := filepath.Clean(filepath.Join(wd, "..", "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("cannot locate repo root from %s: %v", wd, err)
	}

	known := map[string]bool{
		"pubkey":        true,
		"add":           true,
		"revoke":        true,
		"xfer-register": true,
		"xfer-rotate":   true,
		"xfer-status":   true,
		"keyset":        true,
		"servers":       true,
		"lease":         true,
		"sign":          true,
		"pickup":        true,
		"cancel":        true,
		"help":          true,
		"-h":            true,
		"--help":        true,
	}

	var files []string
	for _, rel := range []string{"README.md", "AGENTS.md"} {
		files = append(files, filepath.Join(root, rel))
	}
	for _, pat := range []string{
		filepath.Join(root, "commands", "*.md"),
		filepath.Join(root, "skills", "*", "SKILL.md"),
	} {
		matches, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}

	re := regexp.MustCompile("`sshgate[\\s]+([A-Za-z0-9_-]+)")
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			sub := m[1]
			if !known[sub] {
				rel, _ := filepath.Rel(root, p)
				t.Errorf("%s references unknown CLI subcommand `sshgate %s` (valid: pubkey, add, revoke, xfer-register, xfer-rotate, xfer-status, keyset, help)", rel, sub)
			}
		}
	}
}
