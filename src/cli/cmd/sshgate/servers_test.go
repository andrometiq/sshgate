package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func TestServersArguments(t *testing.T) {
	seedConfigRoot(t, nil)
	command := serversCommandFn
	t.Cleanup(func() { serversCommandFn = command })
	var got []string
	serversCommandFn = func(ctx context.Context, c tools.ServersCeremony, verb string, names []string) int {
		got = append([]string{verb}, names...)
		if r := c.Runner; r == nil || r.Servers == nil || r.Phased.(*ssh.Client).Lease == nil || r.Approvals == nil || c.Lookup == nil || c.SigningKeys == nil || c.Report == nil || c.Out == nil || ctx.Done() == nil {
			t.Errorf("incomplete ceremony %+v", c)
		}
		return 1
	}
	for _, tc := range []struct {
		args []string
		exit int
		want []string
	}{
		{[]string{"enroll"}, 1, []string{"enroll"}},
		{[]string{"enroll", "a", "b"}, 1, []string{"enroll", "a", "b"}},
		{[]string{"check"}, 1, []string{"check"}},
		{[]string{"check", "enroll"}, 1, []string{"check", "enroll"}},
		{[]string{"--help"}, 0, nil},
		{[]string{"enroll", "-h"}, 0, nil},
		{nil, 2, nil},
		{[]string{"remove", "a"}, 2, nil},
		{[]string{"a", "enroll"}, 2, nil},
		{[]string{"enroll", "--yes"}, 2, nil},
		{[]string{"enroll", ""}, 2, nil},
	} {
		got = nil
		if exit := run(append([]string{"servers"}, tc.args...)); exit != tc.exit || !slices.Equal(got, tc.want) {
			t.Errorf("servers %q: exit %d, ran %q; want %d, %q", tc.args, exit, got, tc.exit, tc.want)
		}
	}
}

func TestServersLeaseArguments(t *testing.T) {
	seedConfigRoot(t, nil)
	command := leaseCommandFn
	t.Cleanup(func() { leaseCommandFn = command })
	var got string
	leaseCommandFn = func(ctx context.Context, c tools.ServersCeremony, alias string, want tools.LeaseSwitch) int {
		got = fmt.Sprintf("%s %+v", alias, want)
		if c.Runner == nil || c.Runner.Phased.(*ssh.Client).Lease == nil || c.Runner.Approvals == nil || c.Lease == nil || c.In == nil || c.Out == nil || ctx.Done() == nil {
			t.Errorf("incomplete ceremony %+v", c)
		}
		return 1
	}
	for args, want := range map[string]string{
		"on web-1":           "web-1 {On:true Add:false Replace:false}",
		"on web-1 --add":     "web-1 {On:true Add:true Replace:false}",
		"on --replace web-1": "web-1 {On:true Add:false Replace:true}",
		"off web-1":          "web-1 {On:false Add:false Replace:false}",
		"off on":             "on {On:false Add:false Replace:false}",
		"":                   "", "on": "", "off": "", "web-1": "", "web-1 on": "", "on a b": "", "enable web-1": "", "on --force": "", "on web-1 --force": "",
		"off web-1 --add": "", "off web-1 --replace": "", "on web-1 --add --replace": "", "on --add": "",
	} {
		got = ""
		exit := -1
		text := captureStderr(t, func() { exit = run(append([]string{"servers", "lease"}, strings.Fields(args)...)) })
		if wantExit := map[bool]int{true: 2, false: 1}[want == ""]; exit != wantExit || got != want || (exit == 2) != strings.Contains(text, "sshgate servers lease on <server> [--add | --replace]") {
			t.Errorf("servers lease %s: exit %d, ran %q, want %q; stderr %q", args, exit, got, want, text)
		}
	}
	if exit := run([]string{"servers", "lease", "on", ""}); exit != 2 {
		t.Errorf("no name: exit %d", exit)
	}
}

// The question goes to the socket of the environment, and the answer comes back.
func TestServerLookupAsksTheSocket(t *testing.T) {
	const answer = `{"approval_proto":1,"ok":true,"server_lookup":{"checks":true,"transfer_keys":false,"servers":[{"listed":true}]}}` + "\n"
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
	query := approvalwire.ServerQuery{Name: "web-1", Account: "deploy", Host: "h", Port: 22, Fingerprints: []string{"SHA256:" + strings.Repeat("A", 43)}}
	got, err := serverLookup(t.Context(), []approvalwire.ServerQuery{query})
	if err != nil || !got.Checks || len(got.Servers) != 1 || !got.Servers[0].Listed {
		t.Fatalf("serverLookup = %+v, %v", got, err)
	}
	if line := <-asked; !strings.Contains(line, `"server_lookup_v2"`) || !strings.Contains(line, `"web-1"`) {
		t.Errorf("asked %q", line)
	}
}

// The three ways that `sshgate add` registers a server end in the same step,
// and none of its endings fails the command.
func TestAddEndings(t *testing.T) {
	provision, enroll := provisionAddFn, enrollAddedFn
	t.Cleanup(func() { provisionAddFn, enrollAddedFn = provision, enroll })
	box, id := freshXferLines(t)
	register := "  sshgate xfer-register web-1 --box-pub '" + box + "' --id-pub '" + id + "'\n"
	const fingerprint = "SHA256:web1"
	for way, out := range map[string]tools.ProvisionOutput{
		"fresh":     {XferBoxPub: box, XferIDPub: id},
		"recovery":  {Idempotent: true},
		"repair":    {Idempotent: true, PreservationRepair: true},
		"read-only": {ReadOnlyMode: true},
	} {
		for _, c := range []struct {
			name    string
			ending  tools.AddedEnding
			refused error
			asks    int // older requests, with new keys
			text    string
		}{
			{"done", tools.AddedDone, nil, 0, ""},
			{"older request", tools.AddedRegisterKeys, nil, 1, "  transfer:    registered (label \"web-1\")\n"},
			{"older request declined", tools.AddedRegisterKeys, sign.ErrDenied, 1, "  transfer:    NOT registered (registration DENIED by the operator)\nThe server is added; to enable transfers, re-run:\n" + register},
			{"not on the list", tools.AddedNotDone, nil, 0, "The server is added; to enable transfers, run (it enrolls the server too, if the signer needs that):\n" + register},
		} {
			seedConfigRoot(t, map[string]registry.Entry{"web-1": {Host: "h", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: fingerprint}})
			provisionAddFn = func(context.Context, tools.ProvisionConfig, tools.ProvisionInput) (tools.ProvisionOutput, error) {
				got := out
				got.Alias, got.Fingerprint = "web-1", fingerprint
				return got, nil
			}
			var added []tools.AddedServer
			enrollAddedFn = func(_ context.Context, ceremony tools.ServersCeremony, a tools.AddedServer) tools.AddedEnding {
				if _, ok := ceremony.Runner.Servers.Get("web-1"); !ok || ceremony.Lookup == nil {
					t.Errorf("%s: the step doesn't see the new server: %+v", way, ceremony)
				}
				added = append(added, a)
				_, _ = io.WriteString(ceremony.Out, "<the list>\n")
				return c.ending
			}
			asked := installFakeRegister(t, c.refused)
			code := -1
			text := captureStdout(t, func() { code = run([]string{"add", "web-1", "u@h"}) })
			newKeys := way == "fresh"
			want, asks := tools.AddedServer{Alias: "web-1"}, 0
			if newKeys {
				want.BoxPub, want.IDPub, asks = box, id, c.asks
			}
			if code != 0 || len(added) != 1 || added[0] != want || asked.called != asks {
				t.Errorf("%s, %s: exit %d, step got %+v, %d older requests; want 0, %+v, %d", way, c.name, code, added, asked.called, want, asks)
			}
			if asks > 0 && (asked.req != sign.RegisterXferKeyReq{HostFP: fingerprint, Account: "u", Label: "web-1", BoxPub: box, IDPub: id}) {
				t.Errorf("%s: older request %+v", c.name, asked.req)
			}
			text, last := strings.CutSuffix(text, "To make its reads need a lease from the signer: sshgate servers lease on web-1\n")
			if last != (way != "read-only") {
				t.Errorf("%s, %s: the last line says how to turn the lease on: %v\n%s", way, c.name, last, text)
			}
			_, after, _ := strings.Cut(text, "<the list>\n")
			if shows := strings.Contains(text, "  box: "+box+"\n  id:  "+id+"\n<the list>\n"); shows != newKeys || newKeys && !strings.HasSuffix(after, c.text) || (!newKeys || c.text == "") && after != "" {
				t.Errorf("%s, %s: printed\n%s", way, c.name, text)
			}
		}
	}

	// A server that was not added is not asked for.
	provisionAddFn = func(context.Context, tools.ProvisionConfig, tools.ProvisionInput) (tools.ProvisionOutput, error) {
		return tools.ProvisionOutput{}, errors.New("no")
	}
	enrollAddedFn = func(context.Context, tools.ServersCeremony, tools.AddedServer) tools.AddedEnding {
		t.Error("asked for a server that was not added")
		return tools.AddedDone
	}
	if code := run([]string{"add", "web-1", "u@h"}); code != 1 {
		t.Errorf("exit %d", code)
	}
}
