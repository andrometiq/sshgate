package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// A stop by button holds over a restart of the real signer, until the other
// button ends it.
func TestStopReadsOverARestart(t *testing.T) {
	t.Parallel()
	m := newMatrix(t, matrixOptions{})
	frame, err := os.ReadFile("../../../approvalwire/testdata/local/request-read-lease.json")
	if err != nil {
		t.Fatal(err)
	}
	const list = `{"version":1,"on":false,"last":{"plan_hash":"","by":"telegram:42","at":"2026-01-02T03:04:05Z"},"servers":[{"name":"web-1","account":"deploy","read_only":false,"host":"203.0.113.7","port":22,"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],"enrolled_by":"telegram:42","enrolled_at":"2026-01-02T03:04:05Z"}]}`
	if err := os.WriteFile(filepath.Join(m.keyDir, "server-list.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	reads := func(want bool) {
		t.Helper()
		line := approvalCall(t, m.socket, bytes.TrimSpace(frame))
		answer, _ := aw.DecodeLocalResponse(aw.KindReadLease, []byte(line))
		refusal := ""
		if answer.Error != nil {
			refusal, _ = ap.ParseRefusal(answer.Error.Message)
		}
		if want != (answer.ReadLease != nil) || !want && refusal != ap.RefusalReadsStopped {
			t.Fatal(line)
		}
	}
	// button waits for a message that ends with line, and returns its button.
	button := func(line string) string {
		t.Helper()
		var data string
		eventually(t, 10*time.Second, "message "+line, func() bool {
			for _, call := range m.bot.snapshot() {
				if buttons := callbacks(call); strings.HasSuffix(call.form.Get("text"), "\n\n"+line) && len(buttons) == 1 {
					data = buttons[0]
				}
			}
			return data != ""
		})
		return data
	}
	m.start()
	m.ready()
	reads(true)
	m.bot.command("/live")
	m.bot.tap(button("Reads with a lease: web-1."), 1)
	button("Read leases: stopped.")
	reads(false)
	m.proc.terminate(t)

	m.restart()
	reads(false)
	m.bot.tap(button("Read leases: stopped."), 1)
	button("Reads with a lease: none.") // the new process remembers no reader
	reads(true)
	m.proc.terminate(t)
}
